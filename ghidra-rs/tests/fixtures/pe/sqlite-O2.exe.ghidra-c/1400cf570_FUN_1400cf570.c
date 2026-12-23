
longlong FUN_1400cf570(ulonglong *param_1,undefined8 *param_2,undefined4 *param_3)

{
  short sVar1;
  tm *ptVar2;
  longlong lVar3;
  uint uVar4;
  int iVar5;
  longlong lVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  uint uVar10;
  longlong local_60;
  ulonglong local_58;
  int iStack_50;
  int iStack_4c;
  int local_48;
  int iStack_44;
  int iStack_40;
  undefined4 uStack_3c;
  double local_38;
  undefined8 uStack_30;
  
  local_58 = *param_1;
  local_38 = (double)param_1[4];
  uStack_30 = param_1[5];
  iStack_50 = (int)param_1[1];
  iStack_4c = (int)(param_1[1] >> 0x20);
  local_48 = (int)param_1[2];
  iStack_44 = (int)(param_1[2] >> 0x20);
  iStack_40 = (int)param_1[3];
  uStack_3c = (undefined4)(param_1[3] >> 0x20);
  FUN_1400cf880(&local_58);
  if (iStack_50 - 0x7f6U < 0xffffffbd) {
    iStack_4c = 1;
    local_48 = 1;
    iStack_44 = 0;
    iStack_40 = 0;
    iVar7 = 2000;
    lVar3 = 0;
  }
  else {
    lVar3 = (longlong)(int)(local_38 + 0.5) * 1000;
    iVar7 = iStack_50;
  }
  if (uStack_30._1_1_ == '\0') {
    iVar5 = local_48;
    if (uStack_30._2_1_ == '\0') {
      iVar5 = 1;
    }
    iVar9 = 1;
    if (uStack_30._2_1_ == '\0') {
      iVar7 = 2000;
    }
    else {
      iVar9 = iStack_4c;
    }
    iVar8 = iVar9 + 0xc;
    if (2 < iVar9) {
      iVar8 = iVar9;
    }
    uVar4 = iVar7 - (uint)(iVar9 < 3);
    uVar10 = uVar4 & 0xffff;
    lVar6 = (longlong)
            (((double)(int)((((uVar4 * 0x8ead + 0xa445afc) / 100 + iVar5 +
                              (iVar8 * 0x4ab51 + 0x4ab51) / 10000 + uVar10 / 400) - uVar10 / 100) +
                           2) + -1524.5) * 86400000.0);
    if (uStack_30._3_1_ != '\0') {
      lVar6 = lVar3 + lVar6 + (longlong)iStack_40 * 60000 + (longlong)iStack_44 * 3600000;
    }
  }
  else {
    lVar6 = 0;
  }
  local_60 = lVar6 / 1000 + -0x3118a36940;
  ptVar2 = _localtime64(&local_60);
  if (ptVar2 == (tm *)0x0 || DAT_14011cbc0 != 0) {
    *(undefined4 *)((longlong)param_2 + 0x24) = 1;
    FUN_14000d980((longlong *)*param_2,(undefined8 *)"local time unavailable",-1,'\x01',
                  (undefined *)0xffffffffffffffff);
    *param_3 = 1;
    lVar3 = 0;
  }
  else {
    if (ptVar2->tm_year - 0x1fa4U < 0xffffc687) {
      lVar3 = 0;
    }
    else {
      iVar7 = ptVar2->tm_mon;
      iVar5 = iVar7 + 0xd;
      if (1 < iVar7) {
        iVar5 = iVar7 + 1;
      }
      iVar9 = ptVar2->tm_year - (uint)(iVar7 < 2);
      iVar7 = iVar9 + 0x76c;
      sVar1 = (short)((uint)(iVar7 * -0x147b) >> 0x10);
      iVar7 = iVar7 * 0x147b;
      lVar3 = (longlong)ptVar2->tm_sec * 1000 +
              (longlong)ptVar2->tm_min * 60000 + (longlong)ptVar2->tm_hour * 3600000 +
              (longlong)
              (((double)(int)((iVar9 * 0x8ead + 0xe6746f8U) / 100 +
                              ((iVar7 >> 0x15) - (iVar7 >> 0x1f)) +
                              (int)(short)(((sVar1 >> 3) - (sVar1 >> 0xf)) + 2) +
                             (iVar5 * 0x4ab51 + 0x4ab51) / 10000 + ptVar2->tm_mday) + -1524.5) *
              86400000.0);
    }
    *param_3 = 0;
    lVar3 = lVar3 - lVar6;
  }
  return lVar3;
}

