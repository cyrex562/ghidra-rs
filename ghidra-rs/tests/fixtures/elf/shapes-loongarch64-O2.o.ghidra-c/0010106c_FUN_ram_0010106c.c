
ulong FUN_ram_0010106c(void)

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
  long unaff_fp;
  int unaff_s0_lo;
  ulong uVar10;
  undefined8 uVar11;
  int unaff_s7_lo;
  int unaff_s8_lo;
  
  iVar1 = FUN_ram_0010106c();
  FUN_ram_0010107c();
  iVar2 = FUN_ram_00101088((long)(unaff_s0_lo + 8));
  uVar11 = *(undefined8 *)_FUN_ram_00101000;
  iVar3 = FUN_ram_001010a8(uVar11);
  iVar4 = FUN_ram_001010bc(uVar11);
  iVar5 = FUN_ram_001010d0(uVar11,1000);
  iVar6 = FUN_ram_001010ec((long)(unaff_s0_lo * -0x40),0xffffffff80000000);
  iVar7 = FUN_ram_001010f8();
  iVar8 = FUN_ram_00101104();
  iVar9 = FUN_ram_00101114();
  uVar10 = (ulong)((int)*(undefined8 *)(unaff_fp + -0xd0) + (int)*(undefined8 *)(unaff_fp + -200) +
                   unaff_s8_lo + (int)*(undefined8 *)(unaff_fp + -0xd8) +
                   (int)*(undefined8 *)(unaff_fp + -0xe0) + (int)*(undefined8 *)(unaff_fp + -0xe8) +
                   (int)*(undefined8 *)(unaff_fp + -0xf0) + (int)*(undefined8 *)(unaff_fp + -0xf8) +
                   (int)*(undefined8 *)(unaff_fp + -0x100) + (int)*(undefined8 *)(unaff_fp + -0x108)
                   + (int)*(undefined8 *)(unaff_fp + -0x110) +
                   (int)*(undefined8 *)(unaff_fp + -0x118) + (int)*(undefined8 *)(unaff_fp + -0x120)
                   + (int)*(undefined8 *)(unaff_fp + -0x128) +
                   (int)*(undefined8 *)(unaff_fp + -0x140) + (int)*(undefined8 *)(unaff_fp + -0x130)
                   + (int)*(undefined8 *)(unaff_fp + -0x138) + unaff_s7_lo + iVar1 + iVar2 + iVar6 +
                   iVar7 + iVar4 + iVar3 + iVar5 + iVar8 + iVar9 + *_FUN_ram_00101000);
  FUN_ram_001011d8(FUN_ram_00101000,uVar10);
  return uVar10 & 0xff;
}

