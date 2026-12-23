
void vdbeClrCopy(undefined8 *param_1,undefined8 *param_2,ushort param_3)

{
  undefined8 uVar1;
  undefined8 uVar2;
  
  do {
    vdbeMemClearExternAndSetNull(param_1);
  } while ((*(ushort *)(param_1 + 1) & 0x2400) != 0);
  uVar2 = param_2[1];
  uVar1 = *param_2;
  param_1[2] = param_2[2];
  param_1[1] = uVar2;
  *param_1 = uVar1;
  if ((*(byte *)((long)param_2 + 9) >> 3 & 1) == 0) {
    *(ushort *)(param_1 + 1) = *(ushort *)(param_1 + 1) & 0xe3ff | param_3;
  }
  return;
}

