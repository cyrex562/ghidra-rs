
ulong FUN_ram_0010107c(void)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  long unaff_fp;
  int unaff_s0_lo;
  ulong uVar9;
  int unaff_s1_lo;
  undefined8 uVar10;
  int unaff_s7_lo;
  int unaff_s8_lo;
  
  FUN_ram_0010107c();
  iVar1 = FUN_ram_00101088((long)(unaff_s0_lo + 8));
  uVar10 = *(undefined8 *)_FUN_ram_00101000;
  iVar2 = FUN_ram_001010a8(uVar10);
  iVar3 = FUN_ram_001010bc(uVar10);
  iVar4 = FUN_ram_001010d0(uVar10,1000);
  iVar5 = FUN_ram_001010ec((long)(unaff_s0_lo * -0x40),0xffffffff80000000);
  iVar6 = FUN_ram_001010f8();
  iVar7 = FUN_ram_00101104();
  iVar8 = FUN_ram_00101114();
  uVar9 = (ulong)((int)*(undefined8 *)(unaff_fp + -0xd0) + (int)*(undefined8 *)(unaff_fp + -200) +
                  unaff_s8_lo + (int)*(undefined8 *)(unaff_fp + -0xd8) +
                  (int)*(undefined8 *)(unaff_fp + -0xe0) + (int)*(undefined8 *)(unaff_fp + -0xe8) +
                  (int)*(undefined8 *)(unaff_fp + -0xf0) + (int)*(undefined8 *)(unaff_fp + -0xf8) +
                  (int)*(undefined8 *)(unaff_fp + -0x100) + (int)*(undefined8 *)(unaff_fp + -0x108)
                  + (int)*(undefined8 *)(unaff_fp + -0x110) +
                  (int)*(undefined8 *)(unaff_fp + -0x118) + (int)*(undefined8 *)(unaff_fp + -0x120)
                  + (int)*(undefined8 *)(unaff_fp + -0x128) +
                  (int)*(undefined8 *)(unaff_fp + -0x140) + (int)*(undefined8 *)(unaff_fp + -0x130)
                  + (int)*(undefined8 *)(unaff_fp + -0x138) + unaff_s7_lo + unaff_s1_lo + iVar1 +
                  iVar5 + iVar6 + iVar3 + iVar2 + iVar4 + iVar7 + iVar8 + *_FUN_ram_00101000);
  FUN_ram_001011d8(FUN_ram_00101000,uVar9);
  return uVar9 & 0xff;
}

