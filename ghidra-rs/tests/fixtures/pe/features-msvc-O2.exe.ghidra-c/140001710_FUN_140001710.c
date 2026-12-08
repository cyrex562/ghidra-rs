
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

uint FUN_140001710(uint param_1,longlong param_2)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  undefined8 uVar14;
  double *pdVar15;
  longlong *plVar16;
  uint *puVar17;
  undefined8 uVar18;
  char *pcVar19;
  size_t sVar20;
  ulonglong uVar21;
  undefined8 uVar22;
  longlong lVar23;
  size_t sVar24;
  float fVar25;
  double dVar26;
  undefined8 uVar27;
  double dVar28;
  double dVar29;
  double dVar30;
  double dVar31;
  double dVar32;
  double dVar33;
  double dVar34;
  float fVar35;
  double dVar36;
  undefined1 auStackY_2b8 [32];
  undefined4 local_288;
  undefined4 local_284;
  undefined1 local_280;
  undefined1 local_27f;
  undefined8 local_278;
  uint local_270 [6];
  double local_258 [4];
  double local_238 [4];
  undefined8 local_218;
  undefined8 uStack_210;
  undefined8 local_208;
  undefined8 uStack_200;
  double local_1f8;
  undefined8 uStack_1f0;
  undefined8 local_1e8;
  undefined8 uStack_1e0;
  int local_1d8 [4];
  undefined8 local_1c8;
  undefined8 uStack_1c0;
  undefined8 local_1b8;
  undefined8 uStack_1b0;
  undefined8 local_1a8;
  undefined8 uStack_1a0;
  undefined8 local_198;
  undefined8 uStack_190;
  double local_188 [3];
  uint local_170 [18];
  double local_128;
  undefined8 uStack_120;
  int iStack_11c;
  double local_118;
  char local_108 [96];
  ulonglong local_a8;
  
  local_a8 = DAT_140006040 ^ (ulonglong)auStackY_2b8;
  local_218 = 0x3ff0000000000000;
  uStack_210 = 0x4000000000000000;
  local_288 = CONCAT22(7,(short)param_1);
  local_208 = 0x4008000000000000;
  uStack_200 = 0x4010000000000000;
  local_108[0x16] = '\0';
  local_108[0x17] = '\0';
  local_108[0x18] = '\0';
  local_108[0x19] = '\0';
  local_108[0x1a] = '\0';
  local_108[0x1b] = '\0';
  local_108[0x1c] = '\0';
  local_108[0x1d] = '\0';
  builtin_strncpy(local_108,"Mixed Case Words here",0x16);
  local_108[0x1e] = '\0';
  local_108[0x1f] = '\0';
  fVar35 = (float)(int)param_1;
  local_284 = 0x4030201;
  local_280 = 5;
  local_27f = (undefined1)param_1;
  dVar36 = (double)(int)param_1;
  local_270[1] = 0;
  local_270[2] = 1;
  local_270[3] = 1;
  local_1d8[0] = 1;
  local_1d8[1] = 2;
  local_1d8[2] = 3;
  local_1d8[3] = 4;
  local_270[0] = param_1;
  local_1f8 = dVar36;
  local_278 = FUN_1400021c0(CONCAT44(fVar35,0x3fc00000),0x3f00000040000000);
  uVar14 = FUN_140002220(CONCAT44(fVar35,0x3fc00000),2.0);
  local_238[0] = 0.5;
  local_238[1] = -1.0;
  local_238[2] = 4.0;
  local_128 = 1.0;
  uStack_120 = 0x4000000000000000;
  local_258[0] = 1.0;
  local_258[1] = 2.0;
  local_258[2] = dVar36;
  local_118 = dVar36;
  pdVar15 = FUN_140002250(local_188,local_258,local_238);
  dVar26 = FUN_140001e60(param_1,4000000000,(longlong)DAT_140006220 + -5000000000,2.5,3.25);
  uVar27 = FUN_1400021f0(CONCAT44(fVar35,0x3fc00000),0x3f00000040000000);
  fVar25 = (float)uVar27 + local_278._4_4_;
  dVar28 = FUN_1400022b0(&local_128);
  dVar26 = dVar28 + pdVar15[2] + (double)(fVar25 + (float)uVar14) + 0.0 + dVar26;
  local_278 = FUN_140001ea0(param_1,3.0);
  local_258[0] = 5.4323092248711e-312;
  local_258[1] = -NAN;
  uStack_120 = 9;
  local_128 = (double)(longlong)(int)param_1;
  dVar28 = FUN_140001510(dVar36 * 0.1);
  uVar14 = FUN_140001560(dVar36,1.0);
  dVar29 = FUN_140001ef0(dVar36 + dVar36);
  iVar1 = FUN_140002090(dVar36 * 123.75);
  dVar36 = FUN_140002330((longlong)&local_218,5);
  dVar30 = FUN_1400014b0(dVar26,2.0);
  fVar25 = FUN_1400014c0(fVar35,0.0,1.0);
  plVar16 = FUN_140001f90((longlong *)local_238,(longlong *)local_258,(longlong *)&local_128);
  uVar2 = FUN_1400020d0(local_288);
  iVar3 = FUN_1400020c0(local_288);
  fVar35 = (float)(plVar16[1] + (longlong)((short)uVar2 + iVar3)) + local_278._4_4_;
  puVar17 = FUN_1400010f0(local_170,param_1,1.5);
  local_218 = *(undefined8 *)puVar17;
  uStack_210 = *(undefined8 *)(puVar17 + 2);
  local_208 = *(undefined8 *)(puVar17 + 4);
  uStack_200 = *(undefined8 *)(puVar17 + 6);
  local_1f8 = *(double *)(puVar17 + 8);
  uStack_1f0 = *(undefined8 *)(puVar17 + 10);
  local_1e8 = *(undefined8 *)(puVar17 + 0xc);
  uStack_1e0 = *(undefined8 *)(puVar17 + 0xe);
  local_1c8 = *(undefined8 *)puVar17;
  uStack_1c0 = *(undefined8 *)(puVar17 + 2);
  local_1b8 = *(undefined8 *)(puVar17 + 4);
  uStack_1b0 = *(undefined8 *)(puVar17 + 6);
  local_1a8 = *(undefined8 *)(puVar17 + 8);
  uStack_1a0 = *(undefined8 *)(puVar17 + 10);
  local_198 = *(undefined8 *)(puVar17 + 0xc);
  uStack_190 = *(undefined8 *)(puVar17 + 0xe);
  uVar27 = FUN_1400011d0(0x65);
  uVar18 = FUN_1400011d0(param_1 + 0x30);
  iVar3 = FUN_1400020e0(param_1 * 100);
  pcVar19 = FUN_140001380(param_1);
  local_278 = strlen(pcVar19);
  sVar20 = strlen((char *)&uStack_1f0);
  uVar2 = FUN_140002020(0xcd);
  uVar2 = FUN_140002010(uVar2);
  dVar31 = FUN_140001190((int *)&local_1c8);
  uVar21 = FUN_140001410(param_1 + 2,0xc,3);
  iVar4 = (int)uVar21 + (int)local_278;
  uVar22 = FUN_1400016b0(param_1 + 10);
  lVar23 = FUN_140001040(2,param_1);
  iVar5 = FUN_1400015f0(param_1 * 0x30,0x12,0);
  iVar6 = FUN_140002180(param_1);
  iVar7 = snprintf(local_108 + 0x20,0x40,"%d:%s:%.2f",(ulonglong)param_1);
  dVar32 = (double)FUN_140002150(4,1.0,0x4004000000000000,0x4008000000000000);
  iVar8 = FUN_140001080();
  dVar33 = FUN_1400010b0(&LAB_1400021b0,1.5);
  dVar34 = FUN_1400010b0(&LAB_140001ee0,2.0);
  FUN_140001610();
  FUN_140001e00(local_1d8,(int *)local_270,(int *)&local_128);
  pcVar19 = FUN_140001ec0(param_1 + 2);
  sVar24 = strlen(pcVar19);
  iVar9 = FUN_1400012f0(3);
  iVar10 = FUN_1400012f0(2);
  iVar10 = iVar10 + local_128._0_4_;
  iVar11 = FUN_140001670(param_1 + 2);
  iVar9 = iVar11 + iVar10 + iVar9 + iStack_11c;
  iVar10 = FUN_140001310(&local_284,6);
  iVar11 = FUN_140002460(local_108);
  FUN_140002040(local_108);
  if ((int)param_1 < 2) {
    pcVar19 = "hello";
  }
  else {
    pcVar19 = *(char **)(param_2 + 8);
  }
  iVar12 = FUN_140001290((byte *)"Hello",(byte *)pcVar19);
  iVar13 = FUN_1400014e0(local_108,"esac");
  dVar26 = (double)(iVar12 + iVar13) +
           (double)iVar9 +
           (double)iVar8 + dVar33 + dVar34 +
           (double)iVar7 + dVar32 +
           (double)(int)uVar22 + (double)lVar23 + (double)iVar5 + (double)iVar6 +
           (double)(uVar2 & 0xffff) +
           dVar31 + (double)sVar20 +
           dVar28 + (double)(int)uVar14 + dVar29 +
           (double)iVar1 + dVar36 + dVar30 + (double)fVar25 + dVar26 + (double)fVar35 +
           (double)(iVar4 + (int)uVar18 + (int)uVar27 + iVar3) +
           (double)(uint)(iVar11 + iVar10 + (int)sVar24);
  FUN_140001fb0("%s %s %.3f\n",local_108 + 0x20,local_108,dVar26);
  return (int)dVar26 & 0xff;
}

