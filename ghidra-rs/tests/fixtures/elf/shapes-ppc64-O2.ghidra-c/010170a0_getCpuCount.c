
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

u32 getCpuCount(void)

{
  bool bVar1;
  uint uVar2;
  undefined4 uVar3;
  int iVar7;
  ulong uVar4;
  int *piVar5;
  ulong uVar6;
  long in_r12;
  char in_RESERVE;
  byte in_cr5;
  undefined8 uStack_c0;
  long lStack_b8;
  undefined8 uStack_b0;
  undefined8 uStack_a8;
  undefined8 uStack_a0;
  undefined8 uStack_98;
  undefined8 uStack_90;
  undefined8 uStack_88;
  undefined8 uStack_80;
  undefined8 uStack_78;
  undefined8 uStack_70;
  undefined8 uStack_68;
  undefined8 uStack_60;
  undefined8 uStack_58;
  undefined8 uStack_50;
  undefined8 uStack_48;
  
                    /* Unresolved local var: u32 cpu_count@[???]
                       Unresolved local var: u32 n@[???] */
  uVar4 = (ulong)*(uint *)(in_r12 + 0x2a060);
  if ((ulong)*(uint *)(in_r12 + 0x2a060) == 0) {
    iVar7 = FUN_01017d90(0,0x80,&uStack_c0);
    if ((iVar7 == -1) && (lStack_b8 = in_r12 + 0x194a8, piVar5 = __errno_location(), *piVar5 != 0))
    {
      uVar6 = 0x80;
    }
    else {
      uVar4 = POPCOUNT(in_r12 + 0x194a8) + POPCOUNT(uStack_c0) + POPCOUNT(uStack_b0) +
              POPCOUNT(uStack_a8) + POPCOUNT(uStack_a0) + POPCOUNT(uStack_98) + POPCOUNT(uStack_90)
              + POPCOUNT(uStack_88) + POPCOUNT(uStack_80) + POPCOUNT(uStack_78) +
              POPCOUNT(uStack_70) + POPCOUNT(uStack_68) + POPCOUNT(uStack_60) + POPCOUNT(uStack_58)
              + POPCOUNT(uStack_50) + POPCOUNT(uStack_48) & 0x3ff;
      uVar6 = 0x80;
      if (uVar4 < 0x80) {
        uVar6 = uVar4;
      }
    }
    bVar1 = (in_cr5 >> 3 & 1) == (in_cr5 >> 3 & 1);
    uVar2 = *(uint *)(in_r12 + 0x2a060);
    if ((ulong)uVar2 == 0) {
      if (in_RESERVE != '\0') {
        uVar3 = storeWordConditionalIndexed(uVar6,in_r12 + 0x22060,0x8000);
        *(undefined4 *)(in_r12 + 0x2a060) = uVar3;
      }
    }
    else {
      bVar1 = false;
    }
    uVar4 = (ulong)uVar2;
    if (bVar1) {
      uVar4 = uVar6;
    }
  }
  return (u32)uVar4;
}

