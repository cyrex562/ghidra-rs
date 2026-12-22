
long union_swap(undefined8 param_1)

{
  return (long)(int)((int)param_1 * 0x1000000 + ((uint)((ulong)param_1 >> 8) & 0xff) * 0x10000 +
                     ((uint)((ulong)param_1 >> 0x10) & 0xff) * 0x100 +
                    ((uint)((ulong)param_1 >> 0x18) & 0xff));
}

