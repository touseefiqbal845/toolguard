import type {
  InputSchema,
  JSONSchema,
  SchemaValidator,
  StandardSchemaLike,
  ValidationIssue,
  ValidationResult,
  ZodLike,
} from '../types.js';

function isSchemaValidator<T>(schema: InputSchema<T>): schema is SchemaValidator<T> {
  return typeof (schema as SchemaValidator<T>).validate === 'function';
}

function isStandardSchema<T>(schema: InputSchema<T>): schema is StandardSchemaLike<T> {
  return (
    typeof schema === 'object' &&
    schema !== null &&
    '~standard' in schema &&
    typeof (schema as StandardSchemaLike<T>)['~standard']?.validate === 'function'
  );
}

function isZodLike<T>(schema: InputSchema<T>): schema is ZodLike<T> {
  return typeof (schema as ZodLike<T>).safeParse === 'function';
}

export async function validateWithSchema<T>(
  schema: InputSchema<T>,
  value: unknown,
): Promise<ValidationResult<T>> {
  if (isSchemaValidator(schema)) {
    return schema.validate(value);
  }
  if (isStandardSchema(schema)) {
    const res = await schema['~standard'].validate(value);
    if (!res.issues) {
      return { success: true, data: res.value };
    }
    return {
      success: false,
      issues: res.issues.map((issue) => ({
        path: Array.isArray(issue.path) ? issue.path.map(String).join('.') : '',
        message: issue.message,
      })),
    };
  }
  if (isZodLike(schema)) {
    const res = schema.safeParse(value);
    if (res.success) {
      return { success: true, data: res.data };
    }
    return {
      success: false,
      issues: res.error.issues.map((i) => ({
        path: i.path.map(String).join('.'),
        message: i.message,
      })),
    };
  }
  return {
    success: false,
    issues: [{ path: '', message: 'Unsupported schema validator instance' }],
  };
}

export function extractJsonSchema<T>(schema?: InputSchema<T>): JSONSchema | undefined {
  if (!schema) return undefined;
  if (isSchemaValidator(schema)) {
    return schema.jsonSchema;
  }
  return undefined;
}

/**
 * Zero-dependency fluent schema builder (`v`) for quick, strict, JSON-Schema-generating validation.
 */
export interface FieldSchema<T> extends SchemaValidator<T> {
  readonly jsonSchema: JSONSchema;
  readonly _optional?: boolean;
  optional(): FieldSchema<T | undefined>;
}

function makeField<T>(
  jsonSchema: JSONSchema,
  validateFn: (value: unknown, path: string) => ValidationResult<T>,
  isOptional = false,
): FieldSchema<T> {
  const field: FieldSchema<T> = {
    jsonSchema,
    ...(isOptional ? { _optional: true } : {}),
    validate(value: unknown): ValidationResult<T> {
      return validateFn(value, '');
    },
    optional(): FieldSchema<T | undefined> {
      return makeField<T | undefined>(
        { ...jsonSchema },
        (value: unknown, path: string) => {
          if (value === undefined) {
            return { success: true, data: undefined };
          }
          return validateFn(value, path);
        },
        true,
      );
    },
  };
  return field;
}

export interface StringOptions {
  minLength?: number;
  maxLength?: number;
  pattern?: RegExp;
  description?: string;
}

export interface NumberOptions {
  min?: number;
  max?: number;
  integer?: boolean;
  description?: string;
}

export const v = {
  string(opts?: StringOptions): FieldSchema<string> {
    const jsonSchema: JSONSchema = {
      type: 'string',
      ...(opts?.description !== undefined ? { description: opts.description } : {}),
      ...(opts?.minLength !== undefined ? { minLength: opts.minLength } : {}),
      ...(opts?.maxLength !== undefined ? { maxLength: opts.maxLength } : {}),
      ...(opts?.pattern !== undefined ? { pattern: opts.pattern.source } : {}),
    };
    return makeField<string>(jsonSchema, (value, path) => {
      if (typeof value !== 'string') {
        return {
          success: false,
          issues: [{ path, message: 'Expected string', expected: 'string', actual: typeof value }],
        };
      }
      if (opts?.minLength !== undefined && value.length < opts.minLength) {
        return {
          success: false,
          issues: [
            {
              path,
              message: `String length must be >= ${opts.minLength}`,
              expected: `length >= ${opts.minLength}`,
              actual: value.length,
            },
          ],
        };
      }
      if (opts?.maxLength !== undefined && value.length > opts.maxLength) {
        return {
          success: false,
          issues: [
            {
              path,
              message: `String length must be <= ${opts.maxLength}`,
              expected: `length <= ${opts.maxLength}`,
              actual: value.length,
            },
          ],
        };
      }
      if (opts?.pattern !== undefined && !opts.pattern.test(value)) {
        return {
          success: false,
          issues: [
            {
              path,
              message: `String does not match pattern ${opts.pattern.source}`,
              expected: opts.pattern.source,
              actual: value,
            },
          ],
        };
      }
      return { success: true, data: value };
    });
  },

  number(opts?: NumberOptions): FieldSchema<number> {
    const jsonSchema: JSONSchema = {
      type: opts?.integer ? 'integer' : 'number',
      ...(opts?.description !== undefined ? { description: opts.description } : {}),
      ...(opts?.min !== undefined ? { minimum: opts.min } : {}),
      ...(opts?.max !== undefined ? { maximum: opts.max } : {}),
    };
    return makeField<number>(jsonSchema, (value, path) => {
      if (typeof value !== 'number' || Number.isNaN(value) || !Number.isFinite(value)) {
        return {
          success: false,
          issues: [{ path, message: 'Expected finite number', expected: 'number', actual: value }],
        };
      }
      if (opts?.integer && !Number.isInteger(value)) {
        return {
          success: false,
          issues: [{ path, message: 'Expected integer', expected: 'integer', actual: value }],
        };
      }
      if (opts?.min !== undefined && value < opts.min) {
        return {
          success: false,
          issues: [
            {
              path,
              message: `Number must be >= ${opts.min}`,
              expected: `>= ${opts.min}`,
              actual: value,
            },
          ],
        };
      }
      if (opts?.max !== undefined && value > opts.max) {
        return {
          success: false,
          issues: [
            {
              path,
              message: `Number must be <= ${opts.max}`,
              expected: `<= ${opts.max}`,
              actual: value,
            },
          ],
        };
      }
      return { success: true, data: value };
    });
  },

  boolean(description?: string): FieldSchema<boolean> {
    const jsonSchema: JSONSchema = {
      type: 'boolean',
      ...(description !== undefined ? { description } : {}),
    };
    return makeField<boolean>(jsonSchema, (value, path) => {
      if (typeof value !== 'boolean') {
        return {
          success: false,
          issues: [
            { path, message: 'Expected boolean', expected: 'boolean', actual: typeof value },
          ],
        };
      }
      return { success: true, data: value };
    });
  },

  enum<const T extends readonly string[]>(values: T, description?: string): FieldSchema<T[number]> {
    const jsonSchema: JSONSchema = {
      type: 'string',
      enum: values,
      ...(description !== undefined ? { description } : {}),
    };
    return makeField<T[number]>(jsonSchema, (value, path) => {
      if (typeof value !== 'string' || !values.includes(value)) {
        return {
          success: false,
          issues: [
            {
              path,
              message: `Expected one of: ${values.join(', ')}`,
              expected: values.join(' | '),
              actual: value,
            },
          ],
        };
      }
      return { success: true, data: value as T[number] };
    });
  },

  array<T>(itemSchema: FieldSchema<T>, opts?: { minItems?: number; maxItems?: number; description?: string }): FieldSchema<T[]> {
    const jsonSchema: JSONSchema = {
      type: 'array',
      items: itemSchema.jsonSchema,
      ...(opts?.description !== undefined ? { description: opts.description } : {}),
    };
    return makeField<T[]>(jsonSchema, (value, path) => {
      if (!Array.isArray(value)) {
        return {
          success: false,
          issues: [{ path, message: 'Expected array', expected: 'array', actual: typeof value }],
        };
      }
      if (opts?.minItems !== undefined && value.length < opts.minItems) {
        return {
          success: false,
          issues: [
            {
              path,
              message: `Array length must be >= ${opts.minItems}`,
              expected: `>= ${opts.minItems}`,
              actual: value.length,
            },
          ],
        };
      }
      if (opts?.maxItems !== undefined && value.length > opts.maxItems) {
        return {
          success: false,
          issues: [
            {
              path,
              message: `Array length must be <= ${opts.maxItems}`,
              expected: `<= ${opts.maxItems}`,
              actual: value.length,
            },
          ],
        };
      }
      const issues: ValidationIssue[] = [];
      const out: T[] = [];
      for (let i = 0; i < value.length; i++) {
        const res = itemSchema.validate(value[i]);
        if (!res.success) {
          for (const issue of res.issues ?? []) {
            issues.push({
              ...issue,
              path: path ? `${path}[${i}]${issue.path ? `.${issue.path}` : ''}` : `[${i}]${issue.path ? `.${issue.path}` : ''}`,
            });
          }
        } else {
          out.push(res.data as T);
        }
      }
      if (issues.length > 0) {
        return { success: false, issues };
      }
      return { success: true, data: out };
    });
  },

  object<TShape extends Record<string, FieldSchema<unknown>>>(
    shape: TShape,
    opts?: { allowUnknown?: boolean; description?: string },
  ): FieldSchema<{
    [K in keyof TShape]: TShape[K] extends FieldSchema<infer U> ? U : never;
  }> {
    type OutputType = {
      [K in keyof TShape]: TShape[K] extends FieldSchema<infer U> ? U : never;
    };
    const properties: Record<string, JSONSchema> = {};
    const required: string[] = [];
    for (const [key, field] of Object.entries(shape)) {
      properties[key] = field.jsonSchema;
      if (!field._optional) {
        required.push(key);
      }
    }
    const jsonSchema: JSONSchema = {
      type: 'object',
      properties,
      ...(required.length > 0 ? { required } : {}),
      additionalProperties: opts?.allowUnknown ?? false,
      ...(opts?.description !== undefined ? { description: opts.description } : {}),
    };

    return makeField<OutputType>(jsonSchema, (value, path) => {
      if (value === null || typeof value !== 'object' || Array.isArray(value)) {
        return {
          success: false,
          issues: [{ path, message: 'Expected object', expected: 'object', actual: typeof value }],
        };
      }
      const record = value as Record<string, unknown>;
      const issues: ValidationIssue[] = [];
      const output: Record<string, unknown> = {};

      if (!opts?.allowUnknown) {
        for (const key of Object.keys(record)) {
          if (!(key in shape)) {
            issues.push({
              path: path ? `${path}.${key}` : key,
              message: `Unknown property "${key}"`,
              expected: `one of [${Object.keys(shape).join(', ')}]`,
              actual: key,
            });
          }
        }
      } else {
        for (const [key, val] of Object.entries(record)) {
          if (!(key in shape)) {
            output[key] = val;
          }
        }
      }

      for (const [key, field] of Object.entries(shape)) {
        const val = record[key];
        const fieldPath = path ? `${path}.${key}` : key;
        if (val === undefined && !field._optional) {
          issues.push({
            path: fieldPath,
            message: `Missing required field "${key}"`,
            expected: String(field.jsonSchema.type ?? 'defined'),
            actual: undefined,
          });
          continue;
        }
        const res = field.validate(val);
        if (!res.success) {
          for (const issue of res.issues ?? []) {
            issues.push({
              ...issue,
              path: issue.path ? `${fieldPath}.${issue.path}` : fieldPath,
            });
          }
        } else if (val !== undefined) {
          output[key] = res.data;
        }
      }

      if (issues.length > 0) {
        return { success: false, issues };
      }
      return { success: true, data: output as OutputType };
    });
  },

  record(description?: string): FieldSchema<Record<string, unknown>> {
    const jsonSchema: JSONSchema = {
      type: 'object',
      additionalProperties: true,
      ...(description !== undefined ? { description } : {}),
    };
    return makeField<Record<string, unknown>>(jsonSchema, (value, path) => {
      if (value === null || typeof value !== 'object' || Array.isArray(value)) {
        return {
          success: false,
          issues: [{ path, message: 'Expected object record', expected: 'object', actual: typeof value }],
        };
      }
      return { success: true, data: value as Record<string, unknown> };
    });
  },
};
