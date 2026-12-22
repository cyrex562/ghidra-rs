
void sqlite3VdbeMemShallowCopy(undefined8 *param_1,undefined8 *param_2,ushort param_3)

{
  undefined8 uVar1;
  
  if ((*(byte *)((long)param_1 + 9) & 0x24) != 0) {
    vdbeClrCopy();
    return;
  }
  uVar1 = param_2[1];
  *param_1 = *param_2;
  param_1[1] = uVar1;
  param_1[2] = param_2[2];
  if ((*(byte *)((long)param_2 + 9) & 8) == 0) {
    *(ushort *)(param_1 + 1) = *(ushort *)(param_1 + 1) & 0xe3ff | param_3;
  }
  return;
}

