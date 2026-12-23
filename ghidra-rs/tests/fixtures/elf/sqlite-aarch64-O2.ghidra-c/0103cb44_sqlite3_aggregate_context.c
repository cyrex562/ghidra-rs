
undefined8 sqlite3_aggregate_context(long param_1)

{
  undefined8 uVar1;
  
  if ((*(ushort *)(*(long *)(param_1 + 0x10) + 8) >> 0xd & 1) == 0) {
    uVar1 = createAggContext();
    return uVar1;
  }
  return *(undefined8 *)(*(long *)(param_1 + 0x10) + 0x10);
}

