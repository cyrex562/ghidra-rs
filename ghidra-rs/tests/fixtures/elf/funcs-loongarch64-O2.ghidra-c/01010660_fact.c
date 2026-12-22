
long fact(ulong param_1)

{
  uint uVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  long lVar5;
  ulong uVar6;
  undefined1 in_v0 [16];
  undefined1 auVar7 [16];
  undefined1 in_v1 [16];
  undefined1 auVar8 [16];
  undefined1 in_v2 [16];
  undefined1 auVar9 [16];
  undefined1 in_v3 [16];
  undefined1 auVar10 [16];
  undefined1 in_v4 [16];
  undefined1 auVar11 [16];
  undefined1 in_v5 [16];
  
  lVar5 = 1;
  if (1 < (long)param_1) {
    lVar5 = 1;
    uVar6 = param_1;
    if (8 < param_1) {
      uVar1 = (int)param_1 - 1;
      auVar7 = vld(in_v0,0x1000000,0x450);
      uVar3 = uVar1 & 0xfffffff8;
      uVar6 = (ulong)(int)((int)param_1 - uVar3);
      auVar8 = vreplgr2vr.w(in_v1,param_1);
      auVar8 = vadd.w(auVar8,auVar8,auVar7);
      auVar7 = vldi(auVar7,0x801);
      auVar9 = vldi(in_v2,0xbfc);
      auVar10 = vldi(in_v3,0xbf8);
      auVar11 = vori.b(in_v4,auVar7,0);
      uVar4 = uVar3;
      do {
        in_v5 = vadd.w(in_v5,auVar8,auVar9);
        auVar7 = vmul.w(auVar7,auVar8,auVar7);
        auVar11 = vmul.w(auVar11,in_v5,auVar11);
        uVar4 = uVar4 - 8;
        auVar8 = vadd.w(auVar8,auVar8,auVar10);
      } while (uVar4 != 0);
      auVar7 = vmul.w(auVar7,auVar11,auVar7);
      auVar8 = vshuf4i.w(auVar8,auVar7,0xe);
      auVar7 = vmul.w(auVar7,auVar7,auVar8);
      auVar8 = vreplvei.w(auVar8,auVar7,1);
      auVar7 = vmul.w(auVar7,auVar7,auVar8);
      lVar5 = vpickve2gr.w(0,auVar7,0);
      if (uVar1 == uVar3) {
        return lVar5;
      }
    }
    do {
      lVar5 = (long)((int)uVar6 * (int)lVar5);
      bVar2 = 2 < uVar6;
      uVar6 = (long)((int)uVar6 + -1);
    } while (bVar2);
  }
  return lVar5;
}

