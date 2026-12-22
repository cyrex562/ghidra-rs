
void lengthFunc(long *param_1,undefined8 param_2,long *param_3)

{
  byte bVar1;
  ushort uVar2;
  long lVar3;
  int iVar4;
  byte *pbVar5;
  byte *pbVar6;
  
  lVar3 = *param_3;
  uVar2 = *(ushort *)(lVar3 + 8);
  bVar1 = aType_70[uVar2 & 0x3f];
  if (bVar1 == 3) {
    if (((~uVar2 & 0x202) == 0) && (*(char *)(lVar3 + 10) == '\x01')) {
      pbVar5 = *(byte **)(lVar3 + 0x10);
    }
    else {
      if ((uVar2 & 1) != 0) {
        return;
      }
      pbVar5 = (byte *)valueToText(lVar3,1);
    }
    if (pbVar5 == (byte *)0x0) {
      return;
    }
    pbVar6 = pbVar5;
    while (bVar1 = *pbVar5, bVar1 != 0) {
      pbVar5 = pbVar5 + 1;
      if (0xbf < bVar1) {
        for (; (*pbVar5 & 0xc0) == 0x80; pbVar5 = pbVar5 + 1) {
          pbVar6 = pbVar6 + 1;
        }
      }
    }
    param_1 = (long *)*param_1;
    iVar4 = (int)pbVar5 - (int)pbVar6;
    bVar1 = *(byte *)((long)param_1 + 9);
  }
  else {
    if (bVar1 < 4) {
      if (1 < (byte)(bVar1 - 1)) goto LAB_0042628f;
    }
    else if (bVar1 != 4) {
LAB_0042628f:
      if ((*(byte *)(*param_1 + 9) & 0x24) == 0) {
        *(undefined2 *)(*param_1 + 8) = 1;
        return;
      }
      vdbeMemClearExternAndSetNull();
      return;
    }
    iVar4 = sqlite3ValueBytes(lVar3,1);
    param_1 = (long *)*param_1;
    bVar1 = *(byte *)((long)param_1 + 9);
  }
  if ((bVar1 & 0x24) == 0) {
    *param_1 = (long)iVar4;
    *(undefined2 *)(param_1 + 1) = 4;
    return;
  }
  vdbeReleaseAndSetInt64();
  return;
}

