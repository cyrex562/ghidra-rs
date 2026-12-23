
uint FUN_140008f58(ulonglong *param_1,undefined1 (*param_2) [16])

{
  int iVar1;
  int iVar2;
  double *pdVar3;
  int iVar4;
  uint uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  longlong lVar10;
  uint uVar11;
  ulonglong uVar12;
  undefined8 uVar13;
  double dVar14;
  double dVar15;
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  ulonglong local_d0;
  ulonglong uStack_c8;
  ulonglong local_c0;
  ulonglong uStack_b8;
  double local_b0 [4];
  undefined8 local_90;
  double local_88;
  double local_80;
  double dStack_78;
  
  uVar12 = param_1[1];
  uVar11 = (ushort)(uVar12 >> 0x30) & 0x7fff;
  if (0x402c921effffffff < (uVar12 & 0x7fffffff00000000)) {
    local_d0 = *param_1;
    if (uVar11 == 0x7fff) {
      auVar16 = FUN_14001b110(local_d0,uVar12,local_d0,uVar12);
      *param_2 = auVar16;
      uVar13 = *(undefined8 *)*param_2;
      *(undefined8 *)(param_2[1] + 8) = *(undefined8 *)(*param_2 + 8);
      *(undefined8 *)param_2[1] = uVar13;
      return 0;
    }
    uStack_c8 = uVar12 & 0x7fffffffffffffff;
    iVar4 = -0x80000000;
    if (0x8000ffffffffffff < ~uStack_c8 ||
        CARRY8(~uStack_c8 + 0x7fff000000000000,(ulonglong)(local_d0 == 0))) {
      iVar4 = 0x7fffffff;
    }
    iVar2 = (int)LZCOUNT(uStack_c8);
    if (uStack_c8 == 0) {
      iVar2 = (int)LZCOUNT(local_d0) + 0x40;
    }
    iVar1 = -0x80000000;
    if (local_d0 != 0 || uStack_c8 != 0) {
      iVar1 = -0x3fef - iVar2;
    }
    iVar2 = uVar11 - 0x3fff;
    if ((uVar12 & 0x7fff000000000000) == 0) {
      iVar2 = iVar1;
    }
    if (uVar11 != 0x7fff) {
      iVar4 = iVar2;
    }
    FUN_14000a3c4(&local_c0,&local_d0,(ulonglong)(0x17 - iVar4));
    uVar5 = FUN_140020ca8(local_c0,uStack_b8);
    local_b0[0] = (double)(int)uVar5;
    auVar16 = FUN_140022bfc((ulonglong)local_b0[0]);
    auVar16 = FUN_14001b110(local_c0,uStack_b8,auVar16._0_8_,auVar16._8_8_);
    auVar16 = FUN_14001a698(auVar16._0_8_,auVar16._8_8_,0,0x4017000000000000);
    uVar5 = FUN_140020ca8(auVar16._0_8_,auVar16._8_8_);
    local_b0[1] = (double)(int)uVar5;
    auVar17 = FUN_140022bfc((ulonglong)local_b0[1]);
    auVar16 = FUN_14001b110(auVar16._0_8_,auVar16._8_8_,auVar17._0_8_,auVar17._8_8_);
    auVar16 = FUN_14001a698(auVar16._0_8_,auVar16._8_8_,0,0x4017000000000000);
    uVar5 = FUN_140020ca8(auVar16._0_8_,auVar16._8_8_);
    local_b0[2] = (double)(int)uVar5;
    auVar17 = FUN_140022bfc((ulonglong)local_b0[2]);
    auVar16 = FUN_14001b110(auVar16._0_8_,auVar16._8_8_,auVar17._0_8_,auVar17._8_8_);
    auVar16 = FUN_14001a698(auVar16._0_8_,auVar16._8_8_,0,0x4017000000000000);
    uVar5 = FUN_140020ca8(auVar16._0_8_,auVar16._8_8_);
    local_b0[3] = (double)(int)uVar5;
    auVar17 = FUN_140022bfc((ulonglong)local_b0[3]);
    auVar16 = FUN_14001b110(auVar16._0_8_,auVar16._8_8_,auVar17._0_8_,auVar17._8_8_);
    auVar16 = FUN_14001a698(auVar16._0_8_,auVar16._8_8_,0,0x4017000000000000);
    auVar16 = FUN_1400221a8(auVar16._0_8_,auVar16._8_8_);
    lVar10 = 4;
    local_90 = auVar16._0_8_;
    do {
      pdVar3 = local_b0 + lVar10;
      lVar10 = lVar10 + -1;
    } while (*pdVar3 == 0.0);
    uVar5 = FUN_140008340(local_b0,&local_88,uVar11 - 0x4016,(int)lVar10 + 2,3);
    dVar14 = local_88 + local_80 + dStack_78;
    dVar15 = (local_80 + dStack_78) - (dVar14 - local_88);
    auVar16 = FUN_140022bfc((ulonglong)dVar14);
    if ((longlong)uVar12 < 0) {
      *(longlong *)*param_2 = auVar16._0_8_;
      *(ulonglong *)(*param_2 + 8) = auVar16._8_8_ ^ 0x8000000000000000;
      auVar16 = FUN_140022bfc((ulonglong)dVar15);
      *(longlong *)param_2[1] = auVar16._0_8_;
      *(ulonglong *)(param_2[1] + 8) = auVar16._8_8_ ^ 0x8000000000000000;
      return -uVar5;
    }
    *param_2 = auVar16;
    auVar16 = FUN_140022bfc((ulonglong)dVar15);
    goto LAB_140009534;
  }
  auVar16 = FUN_14001a698(*param_1,uVar12,0x2a53f84eafa3ea6a,0x3ffe45f306dc9c88);
  auVar16 = FUN_14001c008(auVar16._0_8_,auVar16._8_8_,0,0x406f800000000000);
  auVar16 = FUN_14001b110(auVar16._0_8_,auVar16._8_8_,0,0x406f800000000000);
  uVar8 = auVar16._8_8_;
  uVar12 = auVar16._0_8_;
  uVar6 = FUN_140020c1c(uVar12,uVar8);
  uVar5 = (uint)uVar6 & 0x7fffffff;
  auVar17 = FUN_14001a698(uVar12,uVar8,0x8469800000000000,0x3fff921fb54442d1);
  auVar17 = FUN_14001b110(*param_1,param_1[1],auVar17._0_8_,auVar17._8_8_);
  auVar18 = FUN_14001a698(uVar12,uVar8,0x344a4093822299f3,0x3fba3198a2e03707);
  auVar19 = FUN_14001b110(auVar17._0_8_,auVar17._8_8_,auVar18._0_8_,auVar18._8_8_);
  iVar4 = FUN_14001c208(auVar19._0_8_,auVar19._8_8_,0x8469898cc51701b8,0xbffe921fb54442d1);
  if (iVar4 < 0) {
    uVar5 = uVar5 - 1;
    auVar16 = FUN_14001b110(uVar12,uVar8,0,0x3fff000000000000);
LAB_1400095b4:
    auVar17 = FUN_14001a698(auVar16._0_8_,auVar16._8_8_,0x8469800000000000,0x3fff921fb54442d1);
    auVar17 = FUN_14001b110(*param_1,param_1[1],auVar17._0_8_,auVar17._8_8_);
    auVar18 = FUN_14001a698(auVar16._0_8_,auVar16._8_8_,0x344a4093822299f3,0x3fba3198a2e03707);
  }
  else {
    auVar19 = FUN_14001b110(auVar17._0_8_,auVar17._8_8_,auVar18._0_8_,auVar18._8_8_);
    iVar4 = FUN_14001c160(auVar19._0_8_,auVar19._8_8_,0x8469898cc51701b8,0x3ffe921fb54442d1);
    if (0 < iVar4) {
      uVar5 = uVar5 + 1;
      auVar16 = FUN_14001c008(uVar12,uVar8,0,0x3fff000000000000);
      goto LAB_1400095b4;
    }
  }
  uVar13 = auVar17._8_8_;
  uVar8 = auVar17._0_8_;
  uVar6 = auVar16._8_8_;
  uVar12 = auVar16._0_8_;
  auVar16 = FUN_14001b110(uVar8,uVar13,auVar18._0_8_,auVar18._8_8_);
  *param_2 = auVar16;
  if (0x33 < (int)(uVar11 - (auVar16._14_2_ & 0x7fff))) {
    auVar16 = FUN_14001a698(uVar12,uVar6,0x344a400000000000,0x3fba3198a2e03707);
    auVar17 = FUN_14001b110(uVar8,uVar13,auVar16._0_8_,auVar16._8_8_);
    uVar9 = auVar17._8_8_;
    uVar7 = auVar17._0_8_;
    auVar18 = FUN_14001a698(uVar12,uVar6,0x105df531d89cd91,0x3f7127044533e63a);
    auVar19 = FUN_14001b110(uVar8,uVar13,uVar7,uVar9);
    auVar16 = FUN_14001b110(auVar19._0_8_,auVar19._8_8_,auVar16._0_8_,auVar16._8_8_);
    auVar18 = FUN_14001b110(auVar18._0_8_,auVar18._8_8_,auVar16._0_8_,auVar16._8_8_);
    auVar16 = FUN_14001b110(uVar7,uVar9,auVar18._0_8_,auVar18._8_8_);
    *param_2 = auVar16;
    if (0x77 < (int)(uVar11 - (auVar16._14_2_ & 0x7fff))) {
      auVar16 = FUN_14001a698(uVar12,uVar6,0x105e00000000000,0x3f7127044533e63a);
      auVar17 = FUN_14001b110(uVar7,uVar9,auVar16._0_8_,auVar16._8_8_);
      auVar18 = FUN_14001a698(uVar12,uVar6,0xb5f78671cbfb2210,0xbf2859c4ec64ddae);
      auVar19 = FUN_14001b110(uVar7,uVar9,auVar17._0_8_,auVar17._8_8_);
      auVar16 = FUN_14001b110(auVar19._0_8_,auVar19._8_8_,auVar16._0_8_,auVar16._8_8_);
      auVar18 = FUN_14001b110(auVar18._0_8_,auVar18._8_8_,auVar16._0_8_,auVar16._8_8_);
      auVar16 = FUN_14001b110(auVar17._0_8_,auVar17._8_8_,auVar18._0_8_,auVar18._8_8_);
      *param_2 = auVar16;
    }
  }
  auVar16 = FUN_14001b110(auVar17._0_8_,auVar17._8_8_,auVar16._0_8_,auVar16._8_8_);
  auVar16 = FUN_14001b110(auVar16._0_8_,auVar16._8_8_,auVar18._0_8_,auVar18._8_8_);
LAB_140009534:
  param_2[1] = auVar16;
  return uVar5;
}

