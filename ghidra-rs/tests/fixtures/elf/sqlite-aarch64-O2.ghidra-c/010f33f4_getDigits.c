
int getDigits(byte *param_1,char *param_2)

{
  uint uVar1;
  byte bVar2;
  uint uVar3;
  bool bVar4;
  int iVar5;
  byte *pbVar6;
  int iVar7;
  undefined8 *puVar8;
  byte bVar9;
  undefined8 auStack_420 [128];
  undefined8 *puVar10;
  undefined8 *puVar11;
  
  uVar3 = 0xffffffd0;
  iVar5 = 0;
  puVar10 = (undefined8 *)register0x00000008;
  while( true ) {
    bVar2 = param_2[3];
    if (*param_2 == '0') {
      iVar7 = 0;
      pbVar6 = param_1;
    }
    else {
      bVar9 = *param_2 - 0x31;
      iVar7 = 0;
      pbVar6 = param_1 + (ulong)bVar9 + 1;
      do {
        if (*param_1 - 0x3a < 0xfffffff6) {
          return iVar5;
        }
        bVar4 = bVar9 != 0;
        bVar9 = bVar9 - 1;
        iVar7 = (uint)*param_1 + iVar7 * 10 + -0x30;
        param_1 = param_1 + 1;
      } while (bVar4);
    }
    if (iVar7 < (int)((byte)param_2[1] - 0x30 & 0xff)) {
      return iVar5;
    }
    if ((int)(uint)*(ushort *)(yy_reduce_ofst + (ulong)(byte)param_2[2] * 2 + 0x278) < iVar7) {
      return iVar5;
    }
    if ((bVar2 != 0) && (bVar2 != *pbVar6)) break;
    uVar1 = uVar3;
    if (((int)uVar3 < 0) && (uVar1 = uVar3 + 8, uVar3 < 0xfffffff9)) {
      puVar8 = (undefined8 *)((long)auStack_420 + (long)(int)uVar3 + 0x400);
      puVar11 = puVar10;
      uVar3 = uVar1;
    }
    else {
      puVar11 = puVar10 + 1;
      puVar8 = puVar10;
      uVar3 = uVar1;
    }
    param_1 = pbVar6 + 1;
    iVar5 = iVar5 + 1;
    param_2 = param_2 + 4;
    *(int *)*puVar8 = iVar7;
    puVar10 = puVar11;
    if (bVar2 == 0) {
      return iVar5;
    }
  }
  return iVar5;
}

