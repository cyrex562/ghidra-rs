
void sqlite3ColumnSetColl(long param_1,undefined8 *param_2,c_char *param_3)

{
  usize uVar1;
  uint uVar2;
  ulong uVar3;
  c_char *s;
  ulong uVar4;
  
  s = (c_char *)*param_2;
  if (s == (c_char *)0x0) {
    uVar2 = 1;
  }
  else {
    uVar1 = strlen(s);
    uVar2 = ((uint)uVar1 & 0x3fffffff) + 1;
  }
  uVar4 = (ulong)uVar2;
  if ((*(ushort *)((long)param_2 + 0xe) >> 2 & 1) != 0) {
    uVar1 = strlen(s + uVar4);
    uVar4 = (ulong)(uVar2 + ((uint)uVar1 & 0x3fffffff) + 1);
  }
  if (param_3 == (c_char *)0x0) {
    uVar1 = 1;
    uVar3 = uVar4 + 1;
    if (s != (c_char *)0x0) goto LAB_010b30f4;
LAB_010b3134:
    s = (c_char *)sqlite3DbMallocRawNN(param_1,uVar1 + uVar4);
  }
  else {
    uVar1 = strlen(param_3);
    uVar1 = (uVar1 & 0x3fffffff) + 1;
    uVar3 = uVar1 + uVar4;
    if (s == (c_char *)0x0) goto LAB_010b3134;
LAB_010b30f4:
    if (s < *(c_char **)(param_1 + 0x1e8)) {
      if (s < *(c_char **)(param_1 + 0x1d8)) {
        if ((*(c_char **)(param_1 + 0x1e0) <= s) && (uVar3 <= *(ushort *)(param_1 + 0x19e)))
        goto LAB_010b316c;
      }
      else if (uVar3 < 0x81) goto LAB_010b316c;
    }
    s = (c_char *)dbReallocFinish(param_1,s,uVar1 + uVar4);
  }
  if (s == (c_char *)0x0) {
    return;
  }
LAB_010b316c:
  *param_2 = s;
  memcpyFast(s + uVar4,param_3,uVar1);
  *(ushort *)((long)param_2 + 0xe) = *(ushort *)((long)param_2 + 0xe) | 0x200;
  return;
}

