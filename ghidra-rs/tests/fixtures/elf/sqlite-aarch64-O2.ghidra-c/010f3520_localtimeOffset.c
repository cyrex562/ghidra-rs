
long localtimeOffset(undefined8 *param_1,undefined8 *param_2,undefined4 *param_3)

{
  int iVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  tm *ptVar5;
  long lVar6;
  int iVar7;
  long lVar8;
  undefined8 local_60;
  int iStack_58;
  int iStack_54;
  int iStack_50;
  int local_4c;
  int iStack_48;
  undefined4 uStack_44;
  double local_40;
  undefined8 uStack_38;
  long local_18;
  
  local_60 = *param_1;
  uStack_38 = param_1[5];
  local_40 = (double)param_1[4];
  iStack_58 = (int)param_1[1];
  iStack_54 = (int)((ulong)param_1[1] >> 0x20);
  iStack_48 = (int)param_1[3];
  uStack_44 = (undefined4)((ulong)param_1[3] >> 0x20);
  iStack_50 = (int)param_1[2];
  local_4c = (int)((ulong)param_1[2] >> 0x20);
  computeYMD_HMS(&local_60);
  if (iStack_58 - 0x7f6U < 0xffffffbd) {
    lVar6 = 0;
    iVar7 = 2000;
    local_4c = 0;
    iStack_48 = 0;
    iStack_54 = 1;
    iStack_50 = 1;
  }
  else {
    lVar6 = (long)(int)(local_40 + 0.5) * 1000;
    iVar7 = iStack_58;
  }
  if (uStack_38._1_1_ == '\0') {
    iVar2 = iStack_54;
    iVar3 = iStack_50;
    if (uStack_38._2_1_ == '\0') {
      iVar3 = 1;
      iVar2 = 1;
    }
    iVar1 = 2000;
    if (uStack_38._2_1_ != '\0') {
      iVar1 = iVar7;
    }
    iVar7 = iVar2 + 0xc;
    if (2 < iVar2) {
      iVar7 = iVar2;
    }
    uVar4 = iVar1 - (uint)(iVar2 < 3);
    lVar8 = (long)(((double)(int)((((iVar7 * 0x4ab51 + 0x4ab51) / 10000 + iVar3 +
                                    (uVar4 * 0x8ead + 0xa445afc) / 100 + (uVar4 >> 4 & 0xfff) / 0x19
                                   ) - (uVar4 >> 2 & 0x3fff) / 0x19) + 2) + -1524.5) * 86400000.0);
    if (uStack_38._3_1_ != '\0') {
      lVar8 = lVar6 + lVar8 + (long)local_4c * 3600000 + (long)iStack_48 * 60000;
    }
  }
  else {
    lVar8 = 0;
  }
  local_18 = lVar8 / 1000 + -0x3118a36940;
  ptVar5 = localtime(&local_18);
  if ((DAT_011186e0 == 0) && (ptVar5 != (tm *)0x0)) {
    if (ptVar5->tm_year - 0x1fa4U < 0xffffc687) {
      lVar6 = 0;
    }
    else {
      iVar3 = ptVar5->tm_mon;
      iVar7 = iVar3 + 0xd;
      if (1 < iVar3) {
        iVar7 = iVar3 + 1;
      }
      iVar3 = (ptVar5->tm_year - (uint)(iVar3 < 2)) + 0x76c;
      lVar6 = (long)ptVar5->tm_hour * 3600000 + (long)ptVar5->tm_min * 60000 +
              (long)ptVar5->tm_sec * 1000 +
              (long)(((double)(int)(((iVar3 * -0x147b >> 0x13) - (iVar3 * -0x147b >> 0x1f)) +
                                    ((iVar3 * 0x147b >> 0x15) - (iVar3 * 0x147b >> 0x1f)) +
                                    (iVar7 * 0x4ab51 + 0x4ab51) / 10000 + ptVar5->tm_mday +
                                    (iVar3 * 0x8ead + 0xa445afcU) / 100 + 2) + -1524.5) * 86400000.0
                    );
    }
    lVar6 = lVar6 - lVar8;
    *param_3 = 0;
  }
  else {
    *(undefined4 *)((long)param_2 + 0x24) = 1;
    sqlite3VdbeMemSetStr(*param_2,"local time unavailable",0xffffffffffffffff,1,0xffffffffffffffff);
    lVar6 = 0;
    *param_3 = 1;
  }
  return lVar6;
}

