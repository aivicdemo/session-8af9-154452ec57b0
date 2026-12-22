import { APIGatewayProxyEvent, APIGatewayProxyResult } from 'aws-lambda';
import {
  DynamoDBClient,
  BatchWriteItemCommand,
  BatchWriteItemCommandInput,
} from '@aws-sdk/client-dynamodb';
import {
  DynamoDBDocumentClient,
  ScanCommand,
  GetCommand,
  PutCommand,
  UpdateCommand,
  DeleteCommand,
  QueryCommand,
} from '@aws-sdk/lib-dynamodb';
import { randomUUID } from 'crypto';
import {
  extractAuthContext,
  requirePermission,
  AuthError,
  ForbiddenError,
} from './rbac';

const client = new DynamoDBClient({ region: process.env.AWS_REGION || 'ap-northeast-1' });
const docClient = DynamoDBDocumentClient.from(client);
const TABLE_NAME = process.env.MAIN_TABLE || 'juku-management';

const TABLE_INDICES: Record<number, string> = {
  0: 'LOGIN_USERS',
  1: 'STUDENTS',
  2: 'GUARDIANS',
  3: 'CHANNELS',
  4: 'ABSENCES',
  5: 'CLASS_SLOTS',
  6: 'MATCHING_RESULTS',
  7: 'SUBSTITUTIONS',
  8: 'TRIAL_LESSONS',
  9: 'CHILD_RECORDS',
  10: 'FOLLOW_CONTACTS',
  11: 'TUITION_STATUS',
  12: 'AUDIT_LOGS',
  13: 'SUBSTITUTE_SLOTS',
};

interface AuditLogEntry {
  pk: string;
  sk: string;
  userId: string;
  operationType: string;
  targetTable: string;
  targetId?: string;
  details: Record<string, unknown>;
  ipAddress?: string;
  timestamp: number;
}

async function logAudit(
  userId: string,
  operationType: string,
  targetTable: string,
  targetId: string | undefined,
  details: Record<string, unknown>,
  ipAddress?: string
): Promise<void> {
  const timestamp = Date.now();
  const auditEntry: AuditLogEntry = {
    pk: 'AUDIT',
    sk: `${timestamp}#${randomUUID()}`,
    userId,
    operationType,
    targetTable,
    targetId,
    details,
    ipAddress,
    timestamp,
  };

  await docClient.send(
    new PutCommand({
      TableName: TABLE_NAME,
      Item: auditEntry,
    })
  );
}

function getIpAddress(event: APIGatewayProxyEvent): string | undefined {
  return (
    event.requestContext?.identity?.sourceIp ||
    event.headers?.['x-forwarded-for']?.split(',')[0] ||
    undefined
  );
}

function createResponse(
  statusCode: number,
  body: Record<string, unknown> | string
): APIGatewayProxyResult {
  return {
    statusCode,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
    },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  };
}

async function handleGetResources(
  event: APIGatewayProxyEvent
): Promise<APIGatewayProxyResult> {
  try {
    const authContext = extractAuthContext(event);
    if (!authContext) {
      return createResponse(401, { error: 'Unauthorized' });
    }

    requirePermission(authContext.role, 'GET_RESOURCES');

    const resources = {
      tables: TABLE_INDICES,
      user: {
        userId: authContext.userId,
        role: authContext.role,
        name: authContext.name,
      },
      timestamp: new Date().toISOString(),
    };

    return createResponse(200, resources);
  } catch (error) {
    if (error instanceof ForbiddenError) {
      return createResponse(403, { error: error.message });
    }
    if (error instanceof AuthError) {
      return createResponse(401, { error: error.message });
    }
    console.error('Error in handleGetResources:', error);
    return createResponse(500, { error: 'Internal server error' });
  }
}

async function handleBulkInsert(
  event: APIGatewayProxyEvent,
  tableIndex: number
): Promise<APIGatewayProxyResult> {
  try {
    const authContext = extractAuthContext(event);
    if (!authContext) {
      return createResponse(401, { error: 'Unauthorized' });
    }

    const tableName = TABLE_INDICES[tableIndex];
    if (!tableName) {
      return createResponse(400, { error: 'Invalid table index' });
    }

    const bulkAction = `POST_BULK_${tableName}`;
    requirePermission(authContext.role, bulkAction);

    const body = JSON.parse(event.body || '{}');
    const items = body.items || [];

    if (!Array.isArray(items) || items.length === 0) {
      return createResponse(400, { error: 'items must be a non-empty array' });
    }

    const now = Date.now();
    const enrichedItems = items.map((item: Record<string, unknown>) => ({
      ...item,
      pk: tableName,
      sk: item.id || randomUUID(),
      id: item.id || randomUUID(),
      createdAt: item.createdAt || now,
      updatedAt: item.updatedAt || now,
    }));

    let imported = 0;
    let failed = 0;
    const errors: string[] = [];

    // Split into chunks of 25 for BatchWriteItem
    for (let i = 0; i < enrichedItems.length; i += 25) {
      const chunk = enrichedItems.slice(i, i + 25);
      const writeRequests = chunk.map((item) => ({
        PutRequest: {
          Item: item,
        },
      }));

      try {
        const params: BatchWriteItemCommandInput = {
          RequestItems: {
            [TABLE_NAME]: writeRequests,
          },
        };

        await client.send(new BatchWriteItemCommand(params));
        imported += chunk.length;
      } catch (error) {
        failed += chunk.length;
        errors.push(`Batch ${Math.floor(i / 25)}: ${String(error)}`);
      }
    }

    // Log audit
    await logAudit(
      authContext.userId,
      'BULK_INSERT',
      tableName,
      undefined,
      {
        imported,
        failed,
        totalItems: items.length,
      },
      getIpAddress(event)
    );

    return createResponse(200, {
      imported,
      failed,
      errors,
    });
  } catch (error) {
    if (error instanceof ForbiddenError) {
      return createResponse(403, { error: error.message });
    }
    if (error instanceof AuthError) {
      return createResponse(401, { error: error.message });
    }
    console.error('Error in handleBulkInsert:', error);
    return createResponse(500, { error: 'Internal server error' });
  }
}

export const handler = async (
  event: APIGatewayProxyEvent
): Promise<APIGatewayProxyResult> => {
  const path = event.path || '';
  const method = event.httpMethod || 'GET';

  console.log(`${method} ${path}`);

  // GET /resources
  if (method === 'GET' && path === '/resources') {
    return handleGetResources(event);
  }

  // POST /api/{tableIndex}/bulk
  const bulkMatch = path.match(/^\/api\/(\d+)\/bulk$/);
  if (method === 'POST' && bulkMatch) {
    const tableIndex = parseInt(bulkMatch[1], 10);
    return handleBulkInsert(event, tableIndex);
  }

  return createResponse(404, { error: 'Not found' });
};