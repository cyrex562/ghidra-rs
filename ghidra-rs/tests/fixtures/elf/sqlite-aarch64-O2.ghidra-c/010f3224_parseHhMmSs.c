
undefined8 parseHhMmSs(long param_1,long param_2)

{
  uint uVar1;
  bool bVar2;
  int iVar3;
  int iVar4;
  byte bVar5;
  byte *pbVar6;
  byte *pbVar7;
  double dVar8;
  double dVar9;
  int local_44;
  undefined4 local_40;
  undefined4 local_3c;
  int local_38;
  int iStack_34;
  
  iVar3 = getDigits(param_1,"20c:20e",&local_3c,&local_40);
  if (iVar3 != 2) {
    return 1;
  }
  pbVar6 = (byte *)(param_1 + 5);
  if (*pbVar6 == 0x3a) {
    iVar3 = getDigits(param_1 + 6,&DAT_01003894,&local_44);
    if (iVar3 != 1) {
      return 1;
    }
    dVar8 = 0.0;
    pbVar6 = (byte *)(param_1 + 8);
    if (*pbVar6 == 0x2e) {
      pbVar7 = (byte *)(param_1 + 9);
      bVar5 = *pbVar7;
      if (0xf5 < (byte)(bVar5 - 0x3a)) {
        dVar8 = 0.0;
        dVar9 = 1.0;
        do {
          dVar9 = dVar9 * 10.0;
          uVar1 = (uint)bVar5;
          pbVar7 = pbVar7 + 1;
          bVar5 = *pbVar7;
          dVar8 = (double)uVar1 + dVar8 * 10.0 + -48.0;
        } while (0xf5 < (byte)(bVar5 - 0x3a));
        dVar8 = dVar8 / dVar9;
        pbVar6 = pbVar7;
      }
    }
  }
  else {
    dVar8 = 0.0;
    local_44 = 0;
  }
  *(undefined2 *)(param_2 + 0x28) = 0;
  *(undefined1 *)(param_2 + 0x2b) = 1;
  *(undefined4 *)(param_2 + 0x14) = local_3c;
  *(undefined4 *)(param_2 + 0x18) = local_40;
  *(double *)(param_2 + 0x20) = dVar8 + (double)local_44;
  do {
    pbVar7 = pbVar6;
    pbVar6 = pbVar7 + 1;
  } while ((sqlite3CtypeMap[*pbVar7] & 1) != 0);
  *(undefined4 *)(param_2 + 0x1c) = 0;
  bVar5 = *pbVar7;
  if (bVar5 == 0x2d) {
    iVar3 = -1;
LAB_010f3360:
    iVar4 = getDigits(pbVar6,"20b:20e",&iStack_34,&local_38);
    if (iVar4 != 2) {
      return 1;
    }
    local_38 = local_38 + iStack_34 * 0x3c;
    bVar2 = local_38 != 0;
    *(int *)(param_2 + 0x1c) = local_38 * iVar3;
    pbVar6 = pbVar7 + 6;
  }
  else {
    if (bVar5 == 0x2b) {
      iVar3 = 1;
      goto LAB_010f3360;
    }
    bVar2 = false;
    if ((bVar5 & 0xdf) != 0x5a) goto LAB_010f33cc;
  }
  do {
    pbVar7 = pbVar6;
    pbVar6 = pbVar7 + 1;
  } while ((sqlite3CtypeMap[*pbVar7] & 1) != 0);
  *(undefined1 *)(param_2 + 0x2d) = 1;
  bVar5 = *pbVar7;
LAB_010f33cc:
  if (bVar5 == 0) {
    *(bool *)(param_2 + 0x2c) = bVar2;
    return 0;
  }
  return 1;
}

