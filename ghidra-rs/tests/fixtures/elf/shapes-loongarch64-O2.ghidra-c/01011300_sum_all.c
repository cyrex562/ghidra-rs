
long sum_all(ulong param_1)

{
  long lVar1;
  int *piVar2;
  ulong uVar3;
  int *piVar4;
  ulong uVar5;
  int iVar6;
  long lVar7;
  int *in_a5;
  long in_a6;
  int *piVar8;
  long in_t0;
  long in_t1;
  undefined1 in_v0 [16];
  undefined1 auVar9 [16];
  undefined1 in_v1 [16];
  undefined1 auVar10 [16];
  undefined1 in_v2 [16];
  undefined1 auVar11 [16];
  undefined1 in_v3 [16];
  undefined1 auVar12 [16];
  undefined1 in_v4 [16];
  undefined1 auVar13 [16];
  undefined1 in_v5 [16];
  undefined1 auVar14 [16];
  undefined1 local_60 [8];
  int aiStack_58 [2];
  int local_38;
  undefined1 auStack_34 [52];
  
  piVar2 = &local_38;
  if ((long)param_1 < 1) {
    iVar6 = 0;
  }
  else {
    if ((param_1 < 8) ||
       ((local_60 < auStack_34 + (param_1 - 1 & 0xffffffff) * 8 && (piVar2 < aiStack_58)))) {
      uVar3 = 0;
      lVar7 = 0;
      piVar4 = piVar2;
    }
    else {
      uVar5 = (param_1 & 0x7ffffffc) >> 2;
      uVar3 = uVar5 << 2;
      auVar10 = vld(in_v1,0x1000000,0x570);
      auVar11 = vld(in_v2,0x1000000,0x580);
      auVar9 = vldi(in_v0,0);
      piVar4 = piVar2 + uVar5 * 8;
      auVar12 = vori.b(in_v3,auVar9,0);
      uVar5 = uVar3;
      do {
        auVar13 = vreplgr2vr.d(in_v4,piVar2);
        auVar14 = vadd.d(in_v5,auVar13,auVar10);
        piVar8 = (int *)vpickve2gr.d(in_a6,auVar14,0);
        in_a5 = (int *)vpickve2gr.d(in_a5,auVar14,1);
        auVar13 = vadd.d(auVar13,auVar13,auVar11);
        in_a6 = (long)*piVar8;
        piVar8 = (int *)vpickve2gr.d(in_t0,auVar13,0);
        in_t0 = (long)*piVar8;
        piVar8 = (int *)vpickve2gr.d(in_t1,auVar13,1);
        in_t1 = (long)*piVar8;
        auVar13 = vinsgr2vr.w(auVar13,in_a6,0);
        in_v4 = vinsgr2vr.w(auVar13,(long)*in_a5,1);
        auVar13 = vinsgr2vr.w(auVar14,in_t0,0);
        in_v5 = vinsgr2vr.w(auVar13,in_t1,1);
        auVar9 = vadd.w(auVar9,in_v4,auVar9);
        auVar12 = vadd.w(auVar12,in_v5,auVar12);
        uVar5 = uVar5 - 4;
        piVar2 = piVar2 + 8;
      } while (uVar5 != 0);
      auVar9 = vadd.w(auVar9,auVar12,auVar9);
      auVar9 = vhaddw.d.w(auVar9,auVar9,auVar9);
      lVar7 = vpickve2gr.d(0,auVar9,0);
      iVar6 = (int)lVar7;
      if (uVar3 == param_1) goto LAB_ram_010113a0;
    }
    lVar1 = param_1 - uVar3;
    do {
      lVar7 = *piVar4 + lVar7;
      iVar6 = (int)lVar7;
      lVar1 = (long)((int)lVar1 + -1);
      piVar4 = piVar4 + 2;
    } while (lVar1 != 0);
  }
LAB_ram_010113a0:
  return (long)iVar6;
}

