
ulong FUN_ram_00100dec(void)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  undefined8 uVar10;
  ulong uVar11;
  undefined8 uVar12;
  long unaff_fp;
  ulong unaff_s0;
  long unaff_s1;
  float fVar13;
  double dVar14;
  double dVar15;
  undefined8 extraout_var;
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined8 extraout_var_00;
  undefined1 auVar18 [16];
  undefined1 in_v1 [16];
  undefined1 auVar19 [16];
  undefined1 in_v2 [16];
  undefined1 auVar20 [16];
  
  uVar10 = FUN_ram_00100dec();
  *(undefined8 *)(unaff_fp + -200) = uVar10;
  FUN_ram_00100e00(unaff_fp + -0x98);
  uVar10 = FUN_ram_00100e0c(unaff_fp + -0x98);
  *(undefined8 *)(unaff_fp + -0xd0) = uVar10;
  dVar14 = (double)FUN_ram_00100e18();
  if (1 < (long)unaff_s0) {
    uVar11 = FUN_ram_00100e3c(*(undefined8 *)(unaff_s1 + 8));
    return uVar11;
  }
  uVar10 = FUN_ram_00100e3c(0x100000);
  *(undefined8 *)(unaff_fp + -0xd8) = uVar10;
  uVar10 = FUN_ram_00100e54(0x100000,0x73);
  *(undefined8 *)(unaff_fp + -0xe0) = uVar10;
  FUN_ram_00100e6c(unaff_fp + -0xbc,0x100000);
  uVar10 = FUN_ram_00100e78(unaff_fp + -0xbc);
  *(undefined8 *)(unaff_fp + -0xe8) = uVar10;
  uVar10 = FUN_ram_00100e88(unaff_fp + -0x9c);
  *(undefined8 *)(unaff_fp + -0xf0) = uVar10;
  uVar10 = FUN_ram_00100eac(4,1,2,3);
  *(undefined8 *)(unaff_fp + -0xf8) = uVar10;
  uVar10 = FUN_ram_00100ecc(0x100000,5,0x19);
  *(undefined8 *)(unaff_fp + -0x100) = uVar10;
  iVar2 = (int)unaff_s0;
  uVar10 = FUN_ram_00100ee0((long)(iVar2 * 4 + (int)(unaff_s0 << 4)));
  *(undefined8 *)(unaff_fp + -0x108) = uVar10;
  uVar10 = FUN_ram_00100f14((long)(iVar2 + ((int)(unaff_s0 * 0x55555556) +
                                           (int)(unaff_s0 * 0x55555556 >> 0x1f)) * -3),6,7);
  *(undefined8 *)(unaff_fp + -0x110) = uVar10;
  if ((long)unaff_s0 < -2) {
    uVar10 = 0;
  }
  else {
    iVar1 = 0;
    uVar10 = 0;
    do {
      uVar10 = FUN_ram_00100f58(uVar10,(long)(iVar1 * iVar1));
      iVar1 = iVar1 + 1;
    } while (((uint)(unaff_s0 + 2) & ~(uint)((long)(unaff_s0 + 2) >> 0x1f)) + 1 != iVar1);
  }
  uVar12 = FUN_ram_00100f7c();
  *(undefined8 *)(unaff_fp + -0x118) = uVar12;
  uVar12 = FUN_ram_00100f94(1,5);
  dVar15 = _point_dist2;
  *(undefined8 *)(unaff_fp + -0x120) = uVar12;
  auVar19._4_12_ = in_v1._4_12_;
  auVar19._0_4_ = iVar2;
  uVar12 = FUN_ram_00100fb4((double)iVar2 * dVar15);
  *(undefined8 *)(unaff_fp + -0x128) = uVar12;
  auVar16._0_8_ = (double)FUN_ram_00100fc4((double)iVar2);
  auVar16._8_8_ = extraout_var;
  auVar17 = vldi(auVar16,0xfffffffffffffb78);
  auVar17._0_8_ = FUN_ram_00100fd8(auVar17._0_8_);
  auVar17._8_8_ = extraout_var_00;
  auVar18 = vldi(auVar17,0xfffffffffffffc70);
  auVar19 = vldi(auVar19,0xfffffffffffffc14);
  auVar20 = vldi(in_v2,0xfffffffffffffc50);
  dVar15 = (double)FUN_ram_00100ff0(auVar18._0_8_,auVar19._0_8_,auVar20._0_8_);
  fVar13 = (float)FUN_ram_00101000(0x3f800000);
  uVar12 = FUN_ram_00101014(0x11223344);
  *(undefined8 *)(unaff_fp + -0x130) = uVar12;
  uVar12 = FUN_ram_00101034(unaff_s0 & 0xffffffff00000000,unaff_s0 + 0x100000005);
  *(undefined8 *)(unaff_fp + -0x138) = uVar12;
  *(long *)(unaff_fp + -0x140) = (long)(int)fVar13;
  iVar1 = FUN_ram_0010106c(uVar10);
  FUN_ram_0010107c(uVar10);
  iVar2 = FUN_ram_00101088((long)(iVar2 + 8));
  uVar10 = *(undefined8 *)_FUN_ram_00101000;
  iVar3 = FUN_ram_001010a8(uVar10);
  iVar4 = FUN_ram_001010bc(uVar10);
  iVar5 = FUN_ram_001010d0(uVar10,1000);
  iVar6 = FUN_ram_001010ec((long)-(int)(unaff_s0 << 6),0xffffffff80000000);
  iVar7 = FUN_ram_001010f8();
  iVar8 = FUN_ram_00101104();
  iVar9 = FUN_ram_00101114();
  uVar11 = (ulong)((int)*(undefined8 *)(unaff_fp + -0xd0) + (int)*(undefined8 *)(unaff_fp + -200) +
                   (int)dVar14 + (int)*(undefined8 *)(unaff_fp + -0xd8) +
                   (int)*(undefined8 *)(unaff_fp + -0xe0) + (int)*(undefined8 *)(unaff_fp + -0xe8) +
                   (int)*(undefined8 *)(unaff_fp + -0xf0) + (int)*(undefined8 *)(unaff_fp + -0xf8) +
                   (int)*(undefined8 *)(unaff_fp + -0x100) + (int)*(undefined8 *)(unaff_fp + -0x108)
                   + (int)*(undefined8 *)(unaff_fp + -0x110) +
                   (int)*(undefined8 *)(unaff_fp + -0x118) + (int)*(undefined8 *)(unaff_fp + -0x120)
                   + (int)*(undefined8 *)(unaff_fp + -0x128) +
                   (int)*(undefined8 *)(unaff_fp + -0x140) + (int)*(undefined8 *)(unaff_fp + -0x130)
                   + (int)*(undefined8 *)(unaff_fp + -0x138) +
                   (int)(auVar16._0_8_ + dVar15 + (double)(float)auVar17._0_8_) + iVar1 + iVar2 +
                   iVar6 + iVar7 + iVar4 + iVar3 + iVar5 + iVar8 + iVar9 + *_FUN_ram_00101000);
  FUN_ram_001011d8(FUN_ram_00101000,uVar11);
  return uVar11 & 0xff;
}

