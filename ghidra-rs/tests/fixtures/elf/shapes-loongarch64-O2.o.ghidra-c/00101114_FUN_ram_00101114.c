
ulong FUN_ram_00101114(void)

{
  int iVar1;
  long unaff_fp;
  ulong uVar2;
  int unaff_s1_lo;
  int unaff_s2_lo;
  int unaff_s3_lo;
  int unaff_s4_lo;
  int unaff_s5_lo;
  int unaff_s6_lo;
  int unaff_s7_lo;
  int unaff_s8_lo;
  
  iVar1 = FUN_ram_00101114();
  uVar2 = (ulong)((int)*(undefined8 *)(unaff_fp + -0xd0) + (int)*(undefined8 *)(unaff_fp + -200) +
                  unaff_s8_lo + (int)*(undefined8 *)(unaff_fp + -0xd8) +
                  (int)*(undefined8 *)(unaff_fp + -0xe0) + (int)*(undefined8 *)(unaff_fp + -0xe8) +
                  (int)*(undefined8 *)(unaff_fp + -0xf0) + (int)*(undefined8 *)(unaff_fp + -0xf8) +
                  (int)*(undefined8 *)(unaff_fp + -0x100) + (int)*(undefined8 *)(unaff_fp + -0x108)
                  + (int)*(undefined8 *)(unaff_fp + -0x110) +
                  (int)*(undefined8 *)(unaff_fp + -0x118) + (int)*(undefined8 *)(unaff_fp + -0x120)
                  + (int)*(undefined8 *)(unaff_fp + -0x128) +
                  (int)*(undefined8 *)(unaff_fp + -0x140) + (int)*(undefined8 *)(unaff_fp + -0x130)
                  + (int)*(undefined8 *)(unaff_fp + -0x138) + unaff_s7_lo + unaff_s1_lo +
                  unaff_s6_lo + unaff_s2_lo + unaff_s3_lo + unaff_s5_lo + unaff_s4_lo + iVar1 +
                 *_FUN_ram_00101000);
  FUN_ram_001011d8(FUN_ram_00101000,uVar2);
  return uVar2 & 0xff;
}

