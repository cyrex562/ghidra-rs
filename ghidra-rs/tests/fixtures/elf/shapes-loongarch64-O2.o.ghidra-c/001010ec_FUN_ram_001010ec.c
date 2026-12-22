
ulong FUN_ram_001010ec(void)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  long unaff_fp;
  ulong uVar5;
  int unaff_s1_lo;
  int unaff_s5_lo;
  int unaff_s6_lo;
  int unaff_s7_lo;
  int unaff_s8_lo;
  
  iVar1 = FUN_ram_001010ec();
  iVar2 = FUN_ram_001010f8();
  iVar3 = FUN_ram_00101104();
  iVar4 = FUN_ram_00101114();
  uVar5 = (ulong)((int)*(undefined8 *)(unaff_fp + -0xd0) + (int)*(undefined8 *)(unaff_fp + -200) +
                  unaff_s8_lo + (int)*(undefined8 *)(unaff_fp + -0xd8) +
                  (int)*(undefined8 *)(unaff_fp + -0xe0) + (int)*(undefined8 *)(unaff_fp + -0xe8) +
                  (int)*(undefined8 *)(unaff_fp + -0xf0) + (int)*(undefined8 *)(unaff_fp + -0xf8) +
                  (int)*(undefined8 *)(unaff_fp + -0x100) + (int)*(undefined8 *)(unaff_fp + -0x108)
                  + (int)*(undefined8 *)(unaff_fp + -0x110) +
                  (int)*(undefined8 *)(unaff_fp + -0x118) + (int)*(undefined8 *)(unaff_fp + -0x120)
                  + (int)*(undefined8 *)(unaff_fp + -0x128) +
                  (int)*(undefined8 *)(unaff_fp + -0x140) + (int)*(undefined8 *)(unaff_fp + -0x130)
                  + (int)*(undefined8 *)(unaff_fp + -0x138) + unaff_s7_lo + unaff_s1_lo +
                  unaff_s6_lo + iVar1 + iVar2 + unaff_s5_lo + iVar3 + iVar4 + *_FUN_ram_00101000);
  FUN_ram_001011d8(FUN_ram_00101000,uVar5);
  return uVar5 & 0xff;
}

