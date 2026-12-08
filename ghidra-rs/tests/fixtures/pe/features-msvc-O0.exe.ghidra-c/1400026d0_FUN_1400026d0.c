
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

uint FUN_1400026d0(uint param_1,longlong param_2)

{
  int iVar1;
  int iVar2;
  undefined4 uVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  uint uVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  undefined8 uVar19;
  undefined8 uVar20;
  undefined1 *puVar21;
  size_t sVar22;
  undefined8 uVar23;
  char *pcVar24;
  size_t sVar25;
  size_t sVar26;
  longlong lVar27;
  longlong lVar28;
  longlong *plVar29;
  undefined8 *puVar30;
  char *pcVar31;
  double *pdVar32;
  longlong *plVar33;
  undefined1 *puVar34;
  int *piVar35;
  float fVar36;
  double dVar37;
  double dVar38;
  double dVar39;
  double dVar40;
  double dVar41;
  double dVar42;
  double dVar43;
  double dVar44;
  double dVar45;
  undefined1 local_res8;
  undefined1 auStackY_3b8 [32];
  undefined4 local_380;
  short local_36c;
  byte *local_338;
  float fStack_324;
  float local_320;
  float fStack_2dc;
  longlong local_2a8 [2];
  longlong local_298 [2];
  double local_288 [4];
  double local_268 [4];
  double local_248 [4];
  undefined1 local_228 [16];
  undefined1 local_218 [32];
  int local_1f8 [16];
  undefined1 local_1b8 [64];
  undefined8 local_178;
  undefined8 local_170;
  double local_168;
  longlong local_160 [2];
  undefined8 local_150;
  undefined8 local_148;
  undefined8 local_140;
  undefined8 local_138;
  undefined8 local_130;
  undefined1 local_128 [40];
  char local_100 [24];
  uint local_e8 [11];
  int iStack_bc;
  undefined8 local_b8;
  undefined8 local_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  double local_98;
  undefined1 local_90;
  undefined1 local_8f;
  undefined1 local_8e;
  undefined1 local_8d;
  undefined1 local_8c;
  undefined1 local_8b;
  char local_88 [22];
  undefined1 local_72 [10];
  char local_68 [64];
  ulonglong local_28;
  
  local_28 = DAT_1400070c0 ^ (ulonglong)auStackY_3b8;
  fVar36 = (float)(int)param_1;
  local_178 = 0x3ff0000000000000;
  local_170 = 0x4000000000000000;
  local_168 = (double)(int)param_1;
  local_140 = 0x3fe0000000000000;
  local_138 = 0xbff0000000000000;
  local_130 = 0x4010000000000000;
  local_b8 = 0x3ff0000000000000;
  local_b0 = 0x4000000000000000;
  local_a8 = 0x4008000000000000;
  local_a0 = 0x4010000000000000;
  local_98 = (double)(int)param_1;
  local_380 = CONCAT22(7,(short)param_1);
  local_150 = 0x10000000000;
  local_148 = 0xfffffffffffffffb;
  local_160[0] = (longlong)(int)param_1;
  local_160[1] = 9;
  pcVar24 = s_Mixed_Case_Words_here_140007068;
  pcVar31 = local_88;
  for (lVar27 = 0x16; lVar27 != 0; lVar27 = lVar27 + -1) {
    *pcVar31 = *pcVar24;
    pcVar24 = pcVar24 + 1;
    pcVar31 = pcVar31 + 1;
  }
  puVar21 = local_72;
  for (lVar27 = 10; lVar27 != 0; lVar27 = lVar27 + -1) {
    *puVar21 = 0;
    puVar21 = puVar21 + 1;
  }
  local_90 = 1;
  local_8f = 2;
  local_8e = 3;
  local_8d = 4;
  local_8c = 5;
  local_res8 = (undefined1)param_1;
  local_8b = local_res8;
  local_e8[4] = 1;
  local_e8[5] = 2;
  local_e8[6] = 3;
  local_e8[7] = 4;
  local_e8[1] = 0;
  local_e8[2] = 1;
  local_e8[3] = 1;
  local_e8[0] = param_1;
  uVar19 = FUN_140001030(CONCAT44(fVar36,0x3fc00000),0x3f00000040000000);
  uVar20 = FUN_140001070(CONCAT44(fVar36,0x3fc00000),2.0);
  fVar36 = FUN_140001000(CONCAT44(fVar36,0x3fc00000),0x3f00000040000000);
  fStack_324 = (float)((ulonglong)uVar19 >> 0x20);
  local_320 = (float)uVar20;
  puVar30 = &local_178;
  pdVar32 = local_288;
  for (lVar27 = 0x18; lVar27 != 0; lVar27 = lVar27 + -1) {
    *(undefined1 *)pdVar32 = *(undefined1 *)puVar30;
    puVar30 = (undefined8 *)((longlong)puVar30 + 1);
    pdVar32 = (double *)((longlong)pdVar32 + 1);
  }
  dVar37 = FUN_1400010c0(local_288);
  puVar30 = &local_140;
  pdVar32 = local_268;
  for (lVar27 = 0x18; lVar27 != 0; lVar27 = lVar27 + -1) {
    *(undefined1 *)pdVar32 = *(undefined1 *)puVar30;
    puVar30 = (undefined8 *)((longlong)puVar30 + 1);
    pdVar32 = (double *)((longlong)pdVar32 + 1);
  }
  puVar30 = &local_178;
  pdVar32 = local_248;
  for (lVar27 = 0x18; lVar27 != 0; lVar27 = lVar27 + -1) {
    *(undefined1 *)pdVar32 = *(undefined1 *)puVar30;
    puVar30 = (undefined8 *)((longlong)puVar30 + 1);
    pdVar32 = (double *)((longlong)pdVar32 + 1);
  }
  puVar21 = FUN_140001110(local_218,local_248,local_268);
  dVar39 = *(double *)(puVar21 + 0x10);
  dVar38 = FUN_140001200(param_1,4000000000,(longlong)DAT_1400072a0 + -5000000000,2.5,3.25);
  dVar38 = (double)(fVar36 + fStack_324 + local_320) + 0.0 + dVar37 + dVar39 + dVar38;
  iVar1 = FUN_140001280((double)(int)param_1 * 123.75);
  dVar37 = FUN_1400012e0((longlong)&local_b8,5);
  dVar39 = FUN_140001370(dVar38,2.0);
  fVar36 = FUN_1400013c0((float)(int)param_1,0.0,1.0);
  iVar2 = FUN_140001440((double)(int)param_1,1.0);
  dVar40 = FUN_1400014b0((double)(int)param_1 * 0.1);
  dVar41 = FUN_140001520((double)(int)param_1 * 2.0);
  uVar3 = FUN_1400015f0(local_380);
  uVar19 = FUN_1400016b0(param_1,3.0);
  local_36c = (short)uVar3;
  iVar4 = FUN_1400015d0(local_380);
  plVar29 = local_160;
  plVar33 = local_2a8;
  for (lVar27 = 0x10; lVar27 != 0; lVar27 = lVar27 + -1) {
    *(char *)plVar33 = (char)*plVar29;
    plVar29 = (longlong *)((longlong)plVar29 + 1);
    plVar33 = (longlong *)((longlong)plVar33 + 1);
  }
  puVar30 = &local_150;
  plVar29 = local_298;
  for (lVar27 = 0x10; lVar27 != 0; lVar27 = lVar27 + -1) {
    *(undefined1 *)plVar29 = *(undefined1 *)puVar30;
    puVar30 = (undefined8 *)((longlong)puVar30 + 1);
    plVar29 = (longlong *)((longlong)plVar29 + 1);
  }
  puVar21 = FUN_140001620(local_228,local_298,local_2a8);
  lVar27 = *(longlong *)(puVar21 + 8);
  fStack_2dc = (float)((ulonglong)uVar19 >> 0x20);
  puVar21 = FUN_1400016f0(local_1b8,param_1,1.5);
  puVar34 = local_128;
  for (lVar28 = 0x40; lVar28 != 0; lVar28 = lVar28 + -1) {
    *puVar34 = *puVar21;
    puVar21 = puVar21 + 1;
    puVar34 = puVar34 + 1;
  }
  puVar21 = local_128;
  piVar35 = local_1f8;
  for (lVar28 = 0x40; lVar28 != 0; lVar28 = lVar28 + -1) {
    *(undefined1 *)piVar35 = *puVar21;
    puVar21 = puVar21 + 1;
    piVar35 = (int *)((longlong)piVar35 + 1);
  }
  dVar42 = FUN_1400017f0(local_1f8);
  sVar22 = strlen(local_100);
  uVar5 = FUN_1400018c0(0x1234abcd);
  uVar5 = FUN_140001870(uVar5);
  uVar6 = FUN_1400019f0(param_1 + 2,0xc,3);
  uVar19 = FUN_140001b20(param_1 * 100);
  uVar20 = FUN_140001bc0(0x65);
  uVar23 = FUN_140001bc0(param_1 + 0x30);
  pcVar24 = FUN_140001940(param_1);
  sVar25 = strlen(pcVar24);
  iVar7 = FUN_140001ce0(param_1 + 10);
  lVar28 = FUN_140001d60(2,param_1);
  iVar8 = FUN_140001dd0(param_1 * 0x30,0x12,0);
  iVar9 = FUN_140001e80(param_1);
  dVar43 = FUN_140001f40(4,1.0,0x4004000000000000,0x4008000000000000);
  iVar10 = snprintf(local_68,0x40,s__d__s___2f_140007088,(ulonglong)param_1);
  iVar11 = FUN_140002030(param_1,local_380);
  dVar44 = FUN_140002070(&LAB_1400020c0,1.5);
  dVar45 = FUN_140002070(&LAB_1400020e0,2.0);
  FUN_140002100();
  FUN_140002200((longlong)(local_e8 + 4),(longlong)local_e8,(longlong)(local_e8 + 8));
  iVar12 = FUN_140002170(param_1 + 2);
  iVar13 = FUN_1400022f0(2);
  iVar14 = FUN_1400022f0(3);
  uVar15 = FUN_140002330((longlong)&local_90,6);
  pcVar24 = FUN_1400023f0(param_1 + 2);
  sVar26 = strlen(pcVar24);
  iVar16 = FUN_140002440(local_88);
  FUN_1400024c0(local_88);
  if ((int)param_1 < 2) {
    local_338 = (byte *)s_hello_140007094;
  }
  else {
    local_338 = *(byte **)(param_2 + 8);
  }
  iVar17 = FUN_140002570((byte *)s_Hello_14000709c,local_338);
  iVar18 = FUN_140002670(local_88,&DAT_1400070a4);
  dVar37 = dVar38 + (double)iVar1 + dVar37 + dVar39 + (double)fVar36 +
           (double)iVar2 + dVar40 + dVar41 +
           (double)((float)((iVar4 + local_36c) + lVar27) + fStack_2dc) + dVar42 + (double)sVar22 +
           (double)(uVar5 & 0xffff) +
           (double)(int)(uVar6 + (int)uVar19 + (int)uVar20 + (int)uVar23 + (int)sVar25) +
           (double)iVar7 + (double)lVar28 + (double)iVar8 + (double)iVar9 + dVar43 + (double)iVar10
           + (double)iVar11 + dVar44 + dVar45 +
           (double)(int)(iVar12 + local_e8[8] + iStack_bc + iVar13 + iVar14) +
           (double)(uVar15 + (int)sVar26 + iVar16) + (double)(iVar17 + iVar18);
  FUN_140003260(s__s__s___3f_1400070b0,local_68,local_88,dVar37);
  return (int)dVar37 & 0xff;
}

