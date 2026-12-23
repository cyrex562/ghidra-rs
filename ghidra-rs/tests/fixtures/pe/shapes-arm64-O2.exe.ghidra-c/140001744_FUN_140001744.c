
uint FUN_140001744(uint param_1,longlong param_2)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  int iVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  int iVar13;
  uint uVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  int iVar21;
  char *pcVar22;
  longlong lVar23;
  longlong lVar24;
  ulonglong uVar25;
  ulonglong uVar26;
  undefined8 uVar27;
  ulonglong uVar28;
  undefined8 in_x5;
  undefined8 in_x6;
  undefined8 in_x7;
  int *piVar29;
  float fVar30;
  float fVar31;
  undefined1 auVar32 [16];
  undefined1 auVar33 [16];
  undefined1 auVar34 [16];
  byte abStack_c0 [32];
  int local_a0 [4];
  uint local_4;
  
  local_4 = 0x35;
  local_a0[2] = 4;
  local_a0[3] = 3;
  local_a0[0] = 0;
  local_a0[1] = 0;
  iVar1 = FUN_140001018((int *)&DAT_140025050);
  FUN_140001030((undefined8 *)local_a0,param_1);
  iVar2 = FUN_140001018(local_a0);
  auVar32 = FUN_140001060();
  if ((int)param_1 < 2) {
    pcVar22 = "nut";
  }
  else {
    pcVar22 = *(char **)(param_2 + 8);
  }
  iVar3 = FUN_1400010a0(pcVar22);
  iVar4 = FUN_140001108("mississippi",'s');
  FUN_14000113c((longlong)abStack_c0,0x140025084);
  uVar5 = FUN_140001274(abStack_c0);
  uVar6 = FUN_140001328(&local_4);
  uVar27 = 3;
  uVar28 = (ulonglong)param_1;
  iVar7 = FUN_14000135c(4);
  iVar8 = FUN_14000147c((int *)&DAT_140025060,5,0x19);
  uVar9 = FUN_140001578(param_1 * 0x14);
  iVar10 = FUN_1400015ac((int)param_1 % 3,6,7);
  if ((int)param_1 < -2) {
    piVar29 = (int *)0x0;
  }
  else {
    iVar13 = 0;
    piVar29 = (int *)0x0;
    do {
      piVar29 = (int *)FUN_1400015d4(piVar29,iVar13 * iVar13);
      iVar13 = iVar13 + 1;
    } while ((param_1 + 2 & ((int)(param_1 + 2) >> 0x1f ^ 0xffffffffU)) + 1 != iVar13);
  }
  uVar11 = FUN_140001510(param_1,1);
  uVar12 = FUN_140001318(1,5,param_1);
  iVar13 = FUN_1400012e0((double)(int)param_1 * 400.5);
  auVar33 = FUN_1400012c0((double)(int)param_1);
  fVar30 = FUN_1400012b0(1.5,param_1);
  auVar34 = FUN_1400012a4(1.0,5.0,0.25);
  fVar31 = FUN_140001054(1.0);
  uVar14 = FUN_14000104c(0x11223344);
  iVar15 = FUN_140001000((ulonglong)param_1 | 0x200000000,(ulonglong)(param_1 + 1) << 0x20 | 5);
  iVar16 = FUN_140001604(piVar29);
  FUN_140001624(piVar29);
  iVar17 = FUN_140001650(param_1 + 8);
  uVar25 = DAT_14002f008;
  lVar23 = FUN_1400016a0(DAT_14002f008,(longlong)(int)param_1);
  lVar24 = FUN_1400016a8(uVar25,(longlong)(int)param_1);
  uVar25 = FUN_1400016bc(uVar25,1000);
  uVar26 = (ulonglong)param_1;
  iVar18 = FUN_1400016cc(param_1 * -0x40,0x80000000,param_1);
  iVar19 = FUN_1400016ec();
  iVar20 = FUN_1400016ec();
  iVar21 = FUN_140001700(param_1);
  uVar5 = iVar2 + iVar1 + iVar3 + iVar4 + uVar5 + (int)auVar32._0_8_ +
          uVar6 + iVar7 + iVar8 + uVar9 + iVar10 + uVar11 + uVar12 + (int)fVar31 + uVar14 + iVar13 +
          iVar15 + iVar16 + iVar17 + iVar18 + iVar19 + (int)lVar24 + (int)lVar23 + (int)uVar25 +
          iVar20 + iVar21 + DAT_14002f000 + (int)(auVar33._0_8_ + auVar34._0_8_ + (double)fVar30);
  FUN_140001468("total",(ulonglong)uVar5,uVar26,uVar27,uVar28,in_x5,in_x6,in_x7);
  return uVar5 & 0xff;
}

