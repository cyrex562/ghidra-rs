
bool FUN_1400cf2b0(byte *param_1,longlong param_2)

{
  byte bVar1;
  int iVar2;
  int iVar3;
  byte *pbVar4;
  byte *pbVar5;
  bool bVar6;
  double dVar7;
  double dVar8;
  int local_44;
  int local_40;
  undefined4 local_3c;
  undefined4 local_38;
  int local_34;
  
  iVar2 = FUN_1400cf470(param_1,(byte *)"20c:20e");
  if (iVar2 != 2) {
    return true;
  }
  if (param_1[5] == 0x3a) {
    iVar2 = FUN_1400cf470(param_1 + 6,&DAT_140108218);
    if (iVar2 != 1) {
      return true;
    }
    pbVar5 = param_1 + 8;
    dVar7 = 0.0;
    if ((param_1[8] == 0x2e) && (bVar1 = param_1[9], 0xf5 < (byte)(bVar1 - 0x3a))) {
      pbVar5 = param_1 + 9;
      dVar8 = 1.0;
      do {
        dVar7 = dVar7 * 10.0 + (double)(int)(char)bVar1 + -48.0;
        dVar8 = dVar8 * 10.0;
        bVar1 = pbVar5[1];
        pbVar5 = pbVar5 + 1;
      } while (0xf5 < (byte)(bVar1 - 0x3a));
      dVar7 = dVar7 / dVar8;
    }
  }
  else {
    pbVar5 = param_1 + 5;
    local_34 = 0;
    dVar7 = 0.0;
  }
  *(undefined2 *)(param_2 + 0x28) = 0;
  *(undefined1 *)(param_2 + 0x2b) = 1;
  *(undefined4 *)(param_2 + 0x14) = local_3c;
  *(undefined4 *)(param_2 + 0x18) = local_38;
  *(double *)(param_2 + 0x20) = (double)local_34 + dVar7;
  do {
    pbVar4 = pbVar5;
    pbVar5 = pbVar4 + 1;
  } while (((&DAT_1400fd560)[*pbVar4] & 1) != 0);
  *(undefined4 *)(param_2 + 0x1c) = 0;
  bVar1 = *pbVar4;
  if (bVar1 == 0x2d) {
    iVar2 = -1;
LAB_1400cf3f1:
    iVar3 = FUN_1400cf470(pbVar5,(byte *)"20b:20e");
    if (iVar3 != 2) {
      return true;
    }
    iVar3 = local_44 * 0x3c + local_40;
    *(int *)(param_2 + 0x1c) = iVar2 * iVar3;
    bVar6 = iVar3 != 0;
    pbVar5 = pbVar4 + 6;
  }
  else {
    if (bVar1 == 0x2b) {
      iVar2 = 1;
      goto LAB_1400cf3f1;
    }
    bVar6 = false;
    if ((bVar1 & 0xdf) != 0x5a) goto LAB_1400cf456;
  }
  do {
    pbVar4 = pbVar5;
    pbVar5 = pbVar4 + 1;
  } while (((&DAT_1400fd560)[*pbVar4] & 1) != 0);
  *(undefined1 *)(param_2 + 0x2d) = 1;
  bVar1 = *pbVar4;
LAB_1400cf456:
  if (bVar1 == 0) {
    *(bool *)(param_2 + 0x2c) = bVar6;
  }
  return bVar1 != 0;
}

