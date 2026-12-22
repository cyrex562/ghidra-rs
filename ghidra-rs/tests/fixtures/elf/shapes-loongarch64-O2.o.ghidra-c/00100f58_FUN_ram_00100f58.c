
ulong FUN_ram_00100f58(undefined8 param_1,long param_2)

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
  long unaff_fp;
  ulong unaff_s0;
  ulong uVar11;
  ulong unaff_s1;
  ulong unaff_s2;
  long unaff_s3;
  long unaff_s4;
  float fVar12;
  double dVar13;
  undefined8 extraout_var;
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined8 extraout_var_00;
  undefined1 auVar16 [16];
  undefined1 in_v1 [16];
  undefined1 auVar17 [16];
  undefined1 in_v2 [16];
  undefined1 auVar18 [16];
  double unaff_fs0;
  
  while( true ) {
    param_1 = FUN_ram_00100f58(param_1,param_2);
    iVar1 = (int)unaff_s3 + 1;
    unaff_s3 = (long)iVar1;
    if (unaff_s4 == unaff_s3) break;
    param_2 = (long)(iVar1 * iVar1);
  }
  uVar10 = FUN_ram_00100f7c();
  *(undefined8 *)(unaff_fp + -0x118) = uVar10;
  uVar10 = FUN_ram_00100f94(1,5);
  dVar13 = _point_dist2;
  *(undefined8 *)(unaff_fp + -0x120) = uVar10;
  iVar2 = (int)unaff_s0;
  auVar17._4_12_ = in_v1._4_12_;
  auVar17._0_4_ = iVar2;
  uVar10 = FUN_ram_00100fb4((double)iVar2 * dVar13);
  *(undefined8 *)(unaff_fp + -0x128) = uVar10;
  auVar14._0_8_ = (double)FUN_ram_00100fc4((double)iVar2);
  auVar14._8_8_ = extraout_var;
  auVar15 = vldi(auVar14,0xfffffffffffffb78);
  auVar15._0_8_ = FUN_ram_00100fd8(auVar15._0_8_);
  auVar15._8_8_ = extraout_var_00;
  auVar16 = vldi(auVar15,0xfffffffffffffc70);
  auVar17 = vldi(auVar17,0xfffffffffffffc14);
  auVar18 = vldi(in_v2,0xfffffffffffffc50);
  dVar13 = (double)FUN_ram_00100ff0(auVar16._0_8_,auVar17._0_8_,auVar18._0_8_);
  fVar12 = (float)FUN_ram_00101000(0x3f800000);
  uVar10 = FUN_ram_00101014(0x11223344);
  *(undefined8 *)(unaff_fp + -0x130) = uVar10;
  uVar10 = FUN_ram_00101034(unaff_s0 & 0xffffffff00000000 | unaff_s1 >> 0x20,
                            unaff_s0 + (unaff_s2 & 0xffffffff) + 0x100000000);
  *(undefined8 *)(unaff_fp + -0x138) = uVar10;
  *(long *)(unaff_fp + -0x140) = (long)(int)fVar12;
  iVar1 = FUN_ram_0010106c(param_1);
  FUN_ram_0010107c(param_1);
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
                   (int)unaff_fs0 + (int)*(undefined8 *)(unaff_fp + -0xd8) +
                   (int)*(undefined8 *)(unaff_fp + -0xe0) + (int)*(undefined8 *)(unaff_fp + -0xe8) +
                   (int)*(undefined8 *)(unaff_fp + -0xf0) + (int)*(undefined8 *)(unaff_fp + -0xf8) +
                   (int)*(undefined8 *)(unaff_fp + -0x100) + (int)*(undefined8 *)(unaff_fp + -0x108)
                   + (int)*(undefined8 *)(unaff_fp + -0x110) +
                   (int)*(undefined8 *)(unaff_fp + -0x118) + (int)*(undefined8 *)(unaff_fp + -0x120)
                   + (int)*(undefined8 *)(unaff_fp + -0x128) +
                   (int)*(undefined8 *)(unaff_fp + -0x140) + (int)*(undefined8 *)(unaff_fp + -0x130)
                   + (int)*(undefined8 *)(unaff_fp + -0x138) +
                   (int)(auVar14._0_8_ + dVar13 + (double)(float)auVar15._0_8_) + iVar1 + iVar2 +
                   iVar6 + iVar7 + iVar4 + iVar3 + iVar5 + iVar8 + iVar9 + *_FUN_ram_00101000);
  FUN_ram_001011d8(FUN_ram_00101000,uVar11);
  return uVar11 & 0xff;
}

