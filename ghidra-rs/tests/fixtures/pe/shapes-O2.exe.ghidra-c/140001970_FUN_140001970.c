
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

uint FUN_140001970(uint param_1,longlong param_2)

{
  double dVar1;
  double dVar2;
  double dVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int *piVar9;
  longlong lVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  char *pcVar13;
  ulonglong uVar14;
  undefined8 uVar15;
  uint uVar16;
  int iVar17;
  float fVar18;
  float fVar19;
  byte local_118 [32];
  undefined8 local_f8;
  undefined8 uStack_f0;
  uint local_e4;
  int local_e0;
  int local_dc;
  int local_d8;
  uint local_d4;
  uint local_d0;
  int local_cc;
  uint local_c8;
  int local_c4;
  uint local_c0;
  int local_bc;
  uint local_b8;
  uint local_b4;
  int local_b0;
  int local_ac;
  int local_a8;
  int local_a4;
  int local_a0;
  int local_9c;
  
  FUN_140002360();
  local_f8 = 0;
  uStack_f0 = 0x300000004;
  local_e4 = 0x35;
  local_e0 = FUN_140001030((int *)&DAT_14002a130);
  FUN_140001050((undefined1 (*) [16])&local_f8,param_1);
  iVar4 = FUN_140001030((int *)&local_f8);
  dVar1 = FUN_1400010a0();
  if ((int)param_1 < 2) {
    pcVar13 = "nut";
  }
  else {
    pcVar13 = *(char **)(param_2 + 8);
  }
  local_dc = FUN_1400010f0(pcVar13);
  local_d8 = FUN_140001160("mississippi",'s');
  FUN_1400011a0((longlong)local_118,0x14002a164);
  local_d4 = FUN_140001380(local_118);
  local_d0 = FUN_1400014a0(&local_e4);
  uVar15 = 3;
  iVar5 = FUN_1400014e0(4);
  local_cc = FUN_140001660(0x14002a140,5,0x19);
  local_c8 = FUN_140001760(param_1 * 0x14);
  local_c4 = FUN_140001790((int)param_1 % 3,6,7);
  iVar17 = 0;
  if ((int)param_1 < -2) {
    piVar9 = (int *)0x0;
  }
  else {
    iVar6 = param_1 + 2;
    if (iVar6 < 1) {
      iVar6 = 0;
    }
    piVar9 = (int *)0x0;
    do {
      piVar9 = (int *)FUN_1400017b0(piVar9,iVar17 * iVar17);
      iVar17 = iVar17 + 1;
    } while (iVar6 + 1 != iVar17);
  }
  local_c0 = FUN_140001710(param_1,1);
  local_b8 = FUN_140001480(1,5,param_1);
  local_bc = FUN_140001450((double)(int)param_1 * 400.5);
  dVar2 = FUN_140001410((double)(int)param_1);
  fVar18 = FUN_1400013f0(1.5,param_1);
  dVar3 = FUN_1400013d0(1.0,5.0,0.25);
  fVar19 = FUN_140001090(1.0);
  local_b4 = FUN_140001080(0x11223344);
  local_ac = FUN_140001000((ulonglong)param_1 | 0x200000000,(ulonglong)(param_1 + 1) << 0x20 | 5);
  local_a8 = (int)fVar19;
  local_9c = (int)dVar1;
  local_b0 = (int)((double)fVar18 + dVar3 + dVar2);
  local_a4 = FUN_1400017e0(piVar9);
  FUN_140001800(piVar9);
  local_a0 = FUN_140001830(param_1 + 8);
  uVar12 = DAT_140037008;
  lVar10 = FUN_140001870(DAT_140037008,(longlong)(int)param_1);
  uVar11 = FUN_140001880(uVar12,(longlong)(int)param_1);
  uVar12 = FUN_1400018b0(uVar12,1000);
  uVar14 = (ulonglong)param_1;
  iVar17 = FUN_1400018e0(param_1 * -0x40,0x80000000,(byte)param_1);
  iVar6 = FUN_140001910();
  iVar7 = FUN_140001910();
  iVar8 = FUN_140001930(param_1);
  uVar16 = iVar5 + local_cc + local_c8 + local_c4 + local_c0 + local_b8 +
           iVar4 + local_e0 + local_dc + local_d8 + local_d4 + local_d0 + local_9c + local_a8 +
           local_b4 + local_ac + local_bc + local_a4 + local_a0 + iVar17 + iVar6 +
           (int)uVar12 + (int)uVar11 + (int)lVar10 + iVar7 + local_b0 + iVar8 + _DAT_140037000;
  FUN_140001630("total",uVar16,uVar14,uVar15);
  return uVar16 & 0xff;
}

