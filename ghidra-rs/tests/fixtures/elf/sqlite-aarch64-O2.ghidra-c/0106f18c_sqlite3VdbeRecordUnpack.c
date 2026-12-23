
void sqlite3VdbeRecordUnpack(long param_1,uint param_2,byte *param_3,long param_4)

{
  byte *pbVar1;
  byte bVar2;
  byte bVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  undefined8 uVar8;
  long lVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  ulong local_48;
  
  *(undefined1 *)(param_4 + 0x12) = 0;
  lVar9 = *(long *)(param_4 + 8);
  bVar2 = *param_3;
  uVar10 = (uint)bVar2;
  if ((char)bVar2 < '\0') {
    bVar3 = param_3[1];
    if ((char)bVar3 < '\0') {
      if ((char)param_3[2] < 0) {
        uVar4 = sqlite3GetVarint(param_3,&local_48);
        uVar4 = uVar4 & 0xff;
        uVar10 = (uint)local_48;
        if (local_48 >> 0x20 != 0) {
          uVar10 = 0xffffffff;
        }
      }
      else {
        uVar4 = 3;
        uVar10 = (bVar2 & 0x7f) << 0xe | (bVar3 & 0x7f) << 7 | (int)(char)param_3[2];
      }
    }
    else {
      uVar4 = 2;
      uVar10 = (bVar2 & 0x7f) << 7 | (uint)bVar3;
    }
  }
  else {
    uVar4 = 1;
  }
  uVar11 = 0;
  uVar12 = uVar10;
  do {
    if ((uVar10 <= uVar4) || (param_2 < uVar12)) break;
    pbVar1 = param_3 + uVar4;
    bVar2 = *pbVar1;
    uVar7 = (uint)bVar2;
    if ((char)bVar2 < '\0') {
      bVar3 = pbVar1[1];
      if ((char)bVar3 < '\0') {
        if ((char)pbVar1[2] < 0) {
          uVar6 = sqlite3GetVarint(pbVar1,&local_48);
          uVar6 = uVar6 & 0xff;
          uVar7 = (uint)local_48;
          if (local_48 >> 0x20 != 0) {
            uVar7 = 0xffffffff;
          }
        }
        else {
          uVar6 = 3;
          uVar7 = (bVar2 & 0x7f) << 0xe | (bVar3 & 0x7f) << 7 | (int)(char)pbVar1[2];
        }
      }
      else {
        uVar7 = (bVar2 & 0x7f) << 7 | (uint)bVar3;
        uVar6 = 2;
      }
    }
    else {
      uVar6 = 1;
    }
    uVar4 = uVar6 + uVar4;
    *(undefined1 *)(lVar9 + 10) = *(undefined1 *)(param_1 + 4);
    uVar8 = *(undefined8 *)(param_1 + 0x10);
    *(undefined4 *)(lVar9 + 0x20) = 0;
    *(undefined8 *)(lVar9 + 0x10) = 0;
    *(undefined8 *)(lVar9 + 0x28) = uVar8;
    iVar5 = sqlite3VdbeSerialGet(param_3 + uVar12,uVar7,lVar9);
    uVar11 = uVar11 + 1;
    uVar12 = iVar5 + uVar12;
    lVar9 = lVar9 + 0x38;
  } while (uVar11 < *(ushort *)(param_4 + 0x10));
  if ((param_2 < uVar12) && (uVar11 != 0)) {
    if ((*(ushort *)(lVar9 + -0x30) & 0x2400) == 0) {
      *(undefined2 *)(lVar9 + -0x30) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull(lVar9 + -0x38);
    }
  }
  *(short *)(param_4 + 0x10) = (short)uVar11;
  return;
}

