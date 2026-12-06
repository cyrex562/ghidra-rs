
uint FUN_140001d00(uint param_1,longlong param_2)

{
  double dVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  int iVar5;
  undefined *puVar6;
  undefined8 uVar7;
  ulonglong uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  longlong lVar11;
  int iVar12;
  uint uVar13;
  uint uVar14;
  float fVar15;
  double dVar16;
  double dVar17;
  double dVar18;
  double dVar19;
  double dVar20;
  double dVar21;
  ulonglong uVar22;
  double dVar23;
  double dVar24;
  double dVar25;
  double dVar26;
  double dVar27;
  undefined1 auVar28 [16];
  double dVar29;
  double dVar30;
  undefined1 unaff_XMM11 [16];
  undefined1 auVar31 [16];
  uint local_288 [10];
  undefined1 local_260 [24];
  undefined8 local_248;
  undefined8 uStack_240;
  undefined8 local_238;
  undefined8 uStack_230;
  double local_228;
  char local_218 [32];
  double local_1f8;
  double local_1e8;
  longlong lStack_1e0;
  double local_1d8;
  double local_1a0;
  longlong local_198;
  longlong local_190;
  undefined8 local_188;
  longlong local_180;
  double local_178;
  undefined8 local_170;
  uint local_168 [4];
  double local_158;
  undefined8 uStack_150;
  int iStack_14c;
  double local_148;
  int local_140;
  int local_13c;
  int local_138;
  int local_134;
  int local_130;
  int local_12c;
  int local_128;
  int local_124;
  int local_120;
  int local_11c;
  int local_118;
  int local_114;
  int local_110;
  int local_10c;
  uint local_108;
  uint local_104;
  int local_100;
  int local_fc;
  char *local_f8;
  undefined4 local_f0;
  undefined1 local_ec;
  undefined1 local_eb;
  
  dVar30 = (double)(int)param_1;
  local_f8 = (char *)param_2;
  FUN_140002b00();
  local_248 = 0x3ff0000000000000;
  uStack_240 = 0x4000000000000000;
  local_238 = 0x4008000000000000;
  uStack_230 = 0x4010000000000000;
  builtin_strncpy(local_218 + 0x10," here",6);
  local_218[0x16] = '\0';
  local_218[0x17] = '\0';
  local_218[0x18] = '\0';
  local_218[0x19] = '\0';
  local_218[0x1a] = '\0';
  local_218[0x1b] = '\0';
  local_218[0x1c] = '\0';
  local_218[0x1d] = '\0';
  local_218[0x1e] = '\0';
  local_218[0x1f] = '\0';
  builtin_strncpy(local_218,"Mixed Case Words",0x10);
  local_f0 = 0x4030201;
  local_ec = 5;
  local_eb = (undefined1)param_1;
  local_168[1] = 0;
  local_168[2] = 1;
  local_168[3] = 1;
  local_1e8 = 1.0;
  lStack_1e0 = 0x4000000000000000;
  local_228 = dVar30;
  local_1d8 = dVar30;
  local_168[0] = param_1;
  dVar16 = FUN_1400010a0(&local_1e8);
  local_158 = 1.0;
  uStack_150 = 0x4000000000000000;
  local_148 = dVar30;
  FUN_1400010d0(&local_1e8,&local_158,(double *)&DAT_14002b418);
  local_178 = local_1d8;
  local_180 = (longlong)DAT_140038060;
  dVar17 = FUN_140001180((longlong)&local_248,5);
  uVar13 = param_1 & 0xffff | 0x70000;
  uStack_150 = 9;
  local_158 = (double)(longlong)(int)param_1;
  FUN_140001410((longlong *)&local_1e8,(longlong *)&DAT_14002b430,(longlong *)&local_158);
  local_198 = lStack_1e0;
  FUN_140001450(local_288,param_1,1.5);
  local_1f8 = FUN_1400014f0((int *)local_288);
  local_188 = FUN_140003350((longlong)local_260);
  uVar14 = param_1 + 2;
  puVar6 = FUN_140001570(param_1);
  iVar2 = FUN_140003350((longlong)puVar6);
  uVar7 = FUN_1400016f0(param_1 + 10);
  local_140 = (int)uVar7;
  local_190 = FUN_140001710(2,param_1);
  local_138 = FUN_140001760(param_1 * 0x30,0x12,0);
  local_13c = FUN_1400017c0(param_1);
  dVar18 = (double)FUN_140001870(4,1.0,0x4004000000000000,0x4008000000000000);
  local_134 = FUN_1400018a0(&local_1e8,0x40,"%d:%s:%.2f",(ulonglong)param_1);
  local_130 = FUN_140001910();
  dVar19 = FUN_140001950(FUN_1400019a0,1.5);
  local_1a0 = FUN_140001950(FUN_1400019b0,2.0);
  FUN_1400019c0();
  FUN_140001a60((int *)&DAT_14002b460,(int *)local_168,(int *)&local_158);
  local_128 = FUN_140001a10(uVar14);
  local_12c = local_158._0_4_;
  iVar5 = iStack_14c;
  local_124 = FUN_140001ac0(2);
  local_120 = FUN_140001ac0(3);
  uVar3 = FUN_140001af0((longlong)&local_f0,6);
  puVar6 = FUN_140001b60(uVar14);
  local_170 = FUN_140003350((longlong)puVar6);
  local_11c = FUN_140001b90("Mixed Case Words here");
  FUN_140001bd0((longlong)local_218);
  if ((int)param_1 < 2) {
    local_f8 = "hello";
  }
  else {
    local_f8 = *(char **)((longlong)local_f8 + 8);
  }
  uVar7 = FUN_140001690(param_1 + 0x30);
  local_110 = (int)uVar7;
  uVar7 = FUN_140001690(0x65);
  local_10c = (int)uVar7;
  uVar7 = FUN_140001610(param_1 * 100);
  local_118 = (int)uVar7;
  uVar8 = FUN_1400015a0(uVar14,0xc,3);
  local_114 = (int)uVar8;
  uVar14 = FUN_140001550(0x1234abcd);
  local_108 = FUN_140001530(uVar14);
  uVar7 = FUN_140001430(param_1,3.0);
  local_104 = FUN_140001400(uVar13);
  local_100 = FUN_1400013f0(uVar13);
  dVar20 = FUN_140001300(dVar30 + dVar30);
  dVar21 = FUN_1400012e0(dVar30 * 0.1);
  local_fc = FUN_1400012b0(dVar30,1.0);
  auVar31._4_12_ = unaff_XMM11._4_12_;
  auVar31._0_4_ = (float)(int)param_1;
  uVar22 = FUN_140001290(auVar31._0_8_,0,0x3f800000);
  uVar8 = (ulonglong)(uint)auVar31._0_4_ << 0x20 | 0x3fc00000;
  fVar15 = FUN_140001000(uVar8,0x3f00000040000000);
  uVar9 = FUN_140001030(uVar8,0x3f00000040000000);
  uVar10 = FUN_140001070(uVar8,2.0);
  dVar16 = dVar16 + local_178;
  dVar23 = FUN_140001120(param_1,4000000000,local_180 + -5000000000,2.5,3.25);
  dVar23 = dVar23 + dVar16 + (double)((float)uVar10 + (float)((ulonglong)uVar9 >> 0x20) + fVar15) +
                             0.0;
  dVar24 = FUN_140001280(dVar23,2.0);
  iVar4 = FUN_140001160(dVar30 * 123.75);
  dVar25 = (double)local_fc;
  lVar11 = local_198 + ((short)local_104 + local_100);
  uVar13 = local_108 & 0xffff;
  dVar29 = (double)local_140;
  dVar16 = (double)local_190;
  dVar30 = (double)local_138;
  iVar12 = iVar2 + local_110 + local_10c + local_118 + local_114;
  dVar1 = (double)local_134;
  iVar2 = iVar5 + local_124 + local_12c + local_128 + local_120;
  uVar14 = uVar3 + local_11c + (int)local_170;
  auVar28._0_8_ = (double)CONCAT44(0x43300000,(int)local_188);
  auVar28._8_4_ = (int)((ulonglong)local_188 >> 0x20);
  auVar28._12_4_ = 0x45300000;
  dVar27 = local_1f8 +
           (auVar28._8_8_ - 1.9342813113834067e+25) + (auVar28._0_8_ - 4503599627370496.0);
  dVar26 = (double)local_13c;
  dVar19 = dVar19 + (double)local_130 + local_1a0;
  iVar5 = FUN_140001c70(0x14002b47d,(longlong)local_f8);
  uVar3 = FUN_140001cd0(local_218,"esac");
  dVar30 = (double)(int)(uVar3 + iVar5) +
           (double)uVar14 +
           (double)iVar2 +
           dVar19 + dVar18 + dVar1 +
                    (double)iVar12 +
                    (double)uVar13 +
                    (double)((float)((ulonglong)uVar7 >> 0x20) + (float)lVar11) +
                    dVar25 + dVar21 + dVar20 +
                    (double)(float)uVar22 + dVar17 + (double)iVar4 + dVar24 + dVar23 + dVar27 +
                    dVar26 + dVar30 + dVar16 + dVar29;
  FUN_140003230("%s %s %.3f\n",&local_1e8,local_218,dVar30);
  return (int)dVar30 & 0xff;
}

