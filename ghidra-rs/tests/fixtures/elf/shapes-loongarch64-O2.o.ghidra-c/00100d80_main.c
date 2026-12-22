
ulong main(ulong param_1,long param_2)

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
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  int iVar21;
  int iVar22;
  int iVar23;
  int iVar24;
  ulong uVar25;
  undefined8 uVar26;
  float fVar27;
  double dVar28;
  double dVar29;
  undefined1 in_v0 [16];
  undefined1 auVar30 [16];
  undefined8 extraout_var;
  undefined1 auVar31 [16];
  undefined8 extraout_var_00;
  undefined1 auVar32 [16];
  undefined1 in_v1 [16];
  undefined1 auVar33 [16];
  undefined1 in_v2 [16];
  undefined1 auVar34 [16];
  undefined1 uStack0000000000000000;
  undefined1 auStack_bc [32];
  undefined4 local_9c;
  undefined1 auStack_98 [24];
  
  auVar30 = vld(in_v0,0x100000,0);
  auVar30 = vst(auVar30,&uStack0000000000000000,0xffffffffffffff68);
  local_9c = 0x35;
  iVar1 = FUN_ram_00100dec(auVar30._0_8_,0x100000);
  FUN_ram_00100e00(auStack_98,param_1);
  iVar2 = FUN_ram_00100e0c(auStack_98);
  dVar28 = (double)FUN_ram_00100e18();
  if (1 < (long)param_1) {
    uVar25 = FUN_ram_00100e3c(*(undefined8 *)(param_2 + 8));
    return uVar25;
  }
  iVar3 = FUN_ram_00100e3c(0x100000);
  iVar4 = FUN_ram_00100e54(0x100000,0x73);
  FUN_ram_00100e6c(auStack_bc,0x100000);
  iVar5 = FUN_ram_00100e78(auStack_bc);
  iVar6 = FUN_ram_00100e88(&local_9c);
  iVar7 = FUN_ram_00100eac(4,1,2,3,param_1);
  iVar8 = FUN_ram_00100ecc(0x100000,5,0x19);
  iVar17 = (int)param_1;
  iVar9 = FUN_ram_00100ee0((long)(iVar17 * 4 + (int)(param_1 << 4)));
  iVar10 = FUN_ram_00100f14((long)(iVar17 + ((int)(param_1 * 0x55555556) +
                                            (int)(param_1 * 0x55555556 >> 0x1f)) * -3),6,7);
  if ((long)param_1 < -2) {
    uVar26 = 0;
  }
  else {
    iVar11 = 0;
    uVar26 = 0;
    do {
      uVar26 = FUN_ram_00100f58(uVar26,(long)(iVar11 * iVar11));
      iVar11 = iVar11 + 1;
    } while (((uint)(param_1 + 2) & ~(uint)((long)(param_1 + 2) >> 0x1f)) + 1 != iVar11);
  }
  iVar11 = FUN_ram_00100f7c(param_1,1);
  iVar12 = FUN_ram_00100f94(1,5,param_1);
  auVar33._4_12_ = in_v1._4_12_;
  auVar33._0_4_ = iVar17;
  iVar13 = FUN_ram_00100fb4((double)iVar17 * _point_dist2);
  auVar30._0_8_ = (double)FUN_ram_00100fc4((double)iVar17);
  auVar30._8_8_ = extraout_var;
  auVar31 = vldi(auVar30,0xfffffffffffffb78);
  auVar31._0_8_ = FUN_ram_00100fd8(auVar31._0_8_,param_1);
  auVar31._8_8_ = extraout_var_00;
  auVar32 = vldi(auVar31,0xfffffffffffffc70);
  auVar33 = vldi(auVar33,0xfffffffffffffc14);
  auVar34 = vldi(in_v2,0xfffffffffffffc50);
  dVar29 = (double)FUN_ram_00100ff0(auVar32._0_8_,auVar33._0_8_,auVar34._0_8_);
  fVar27 = (float)FUN_ram_00101000(0x3f800000);
  iVar14 = FUN_ram_00101014(0x11223344);
  iVar15 = FUN_ram_00101034(param_1 & 0xffffffff00000000,param_1 + 0x100000005);
  iVar16 = FUN_ram_0010106c(uVar26);
  FUN_ram_0010107c(uVar26);
  iVar17 = FUN_ram_00101088((long)(iVar17 + 8));
  uVar26 = *(undefined8 *)_FUN_ram_00101000;
  iVar18 = FUN_ram_001010a8(uVar26,param_1);
  iVar19 = FUN_ram_001010bc(uVar26,param_1);
  iVar20 = FUN_ram_001010d0(uVar26,1000);
  iVar21 = FUN_ram_001010ec((long)-(int)(param_1 << 6),0xffffffff80000000,param_1);
  iVar22 = FUN_ram_001010f8();
  iVar23 = FUN_ram_00101104();
  iVar24 = FUN_ram_00101114(param_1);
  uVar25 = (ulong)(iVar2 + iVar1 + (int)dVar28 + iVar3 + iVar4 + iVar5 + iVar6 + iVar7 + iVar8 +
                   iVar9 + iVar10 + iVar11 + iVar12 + iVar13 + (int)fVar27 + iVar14 + iVar15 +
                   (int)(auVar30._0_8_ + dVar29 + (double)(float)auVar31._0_8_) + iVar16 + iVar17 +
                   iVar21 + iVar22 + iVar19 + iVar18 + iVar20 + iVar23 + iVar24 + *_FUN_ram_00101000
                  );
  FUN_ram_001011d8(FUN_ram_00101000,uVar25);
  return uVar25 & 0xff;
}

