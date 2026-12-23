
uint FUN_00401610(uint param_1,int param_2)

{
  uint uVar1;
  uint uVar2;
  short sVar3;
  int iVar4;
  int iVar5;
  char *pcVar6;
  int iVar7;
  int iVar8;
  uint uVar9;
  uint uVar10;
  int iVar11;
  int iVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  uint uVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  int iVar21;
  int iVar22;
  int iVar23;
  int iVar24;
  int *piVar25;
  int iVar26;
  uint in_fpscr;
  undefined4 uVar27;
  undefined4 uVar28;
  float fVar29;
  undefined4 uVar30;
  float fVar31;
  undefined4 extraout_s1;
  undefined4 extraout_s1_00;
  undefined4 extraout_s1_01;
  double dVar32;
  undefined8 uVar33;
  undefined8 uVar34;
  byte abStack_84 [32];
  uint local_64;
  int local_60 [15];
  
  local_60[0] = 0;
  local_60[1] = 0;
  local_60[2] = 4;
  local_60[3] = 3;
  local_64 = 0x35;
  iVar4 = FUN_00401014((int *)&DAT_0042d048);
  FUN_0040102a(local_60,param_1);
  iVar5 = FUN_00401014(local_60);
  uVar27 = FUN_00401064();
  if ((int)param_1 < 2) {
    pcVar6 = "nut";
  }
  else {
    pcVar6 = *(char **)(param_2 + 4);
  }
  iVar7 = FUN_004010aa(pcVar6);
  iVar8 = FUN_004010f4("mississippi",'s');
  FUN_00401122((undefined8 *)abStack_84,(undefined1 (*) [16])"shapes");
  uVar9 = FUN_004011a4(abStack_84);
  uVar10 = FUN_00401298(&local_64);
  iVar11 = FUN_004012d0(4);
  iVar12 = FUN_004013ba((int *)&DAT_0042d058,5,0x19);
  uVar13 = FUN_0040146c(param_1 * 0x14);
  iVar14 = FUN_00401496((int)param_1 % 3,6,7);
  piVar25 = (int *)0x0;
  if (-3 < (int)param_1) {
    iVar26 = 0;
    do {
      piVar25 = (int *)FUN_004014bc(piVar25,iVar26 * iVar26);
      iVar26 = iVar26 + 1;
    } while ((param_1 + 2 & ~((int)(param_1 + 2) >> 0x1f)) + 1 != iVar26);
  }
  uVar15 = FUN_00401434(param_1,1);
  sVar3 = FUN_00401280(1,5,(short)param_1);
  dVar32 = (double)VectorSignedToFloat(param_1,(byte)(in_fpscr >> 0x16) & 3);
  iVar26 = FUN_00401230(SUB84(dVar32 * 400.5,0),(int)((ulonglong)(dVar32 * 400.5) >> 0x20));
  uVar28 = FUN_00401202();
  fVar29 = FUN_004011e4(1.5,param_1);
  uVar30 = FUN_004011d2();
  fVar31 = FUN_00401052(1.0);
  uVar16 = FUN_00401046(0x11223344);
  iVar17 = FUN_00401000(param_1,2,5,param_1 + 1);
  iVar18 = FUN_004014d6(piVar25);
  FUN_004014f4(piVar25);
  iVar19 = FUN_0040150e(param_1 + 8);
  uVar2 = DAT_0043700c;
  uVar1 = DAT_00437008;
  uVar33 = FUN_00401532(DAT_00437008,DAT_0043700c,param_1,(int)param_1 >> 0x1f);
  iVar20 = FUN_0040154a(uVar1,uVar2,param_1,(int)param_1 >> 0x1f);
  uVar34 = FUN_00401576(uVar1,uVar2,1000,0);
  iVar21 = FUN_004015a0(param_1 * -0x40,0x80000000,param_1);
  iVar22 = FUN_004015c0();
  iVar23 = FUN_004015c0();
  iVar24 = FUN_004015d8(param_1);
  uVar9 = iVar24 + iVar18 + iVar4 + iVar5 + (int)(longlong)(double)CONCAT44(extraout_s1,uVar27) +
                            iVar7 + iVar8 + uVar9 + uVar10 + iVar11 + iVar12 + uVar13 + iVar14 +
                            uVar15 + (int)sVar3 + iVar26 + (int)fVar31 + uVar16 + iVar17 +
                            (int)(longlong)
                                 ((double)CONCAT44(extraout_s1_00,uVar28) +
                                 (double)CONCAT44(extraout_s1_01,uVar30) + (double)fVar29) + iVar19
                   + iVar21 + iVar22 + iVar20 + (int)uVar33 + (int)uVar34 + iVar23 + DAT_00437000;
  FUN_004013a0("total");
  return uVar9 & 0xff;
}

