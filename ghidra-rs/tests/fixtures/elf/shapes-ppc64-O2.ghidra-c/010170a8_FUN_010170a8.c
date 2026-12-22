
ulong FUN_010170a8(void)

{
  bool bVar1;
  int iVar5;
  ulong uVar2;
  int *piVar3;
  ulong uVar4;
  char in_RESERVE;
  byte in_cr5;
  undefined8 local_c0;
  undefined1 *local_b8;
  undefined8 local_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  undefined8 local_80;
  undefined8 local_78;
  undefined8 local_70;
  undefined8 local_68;
  undefined8 local_60;
  undefined8 local_58;
  undefined8 local_50;
  undefined8 local_48;
  
  uVar2 = (ulong)global.cpu_count;
  if ((ulong)global.cpu_count == 0) {
                    /* Unresolved local var: usize[16] cpu_set@[???]
                       Unresolved local var: usize[16] set@[???] */
    iVar5 = FUN_01017d90(0,0x80,&local_c0);
    local_b8 = &_TOC_;
    if ((iVar5 == -1) && (piVar3 = __errno_location(), *piVar3 != 0)) {
      uVar4 = 0x80;
    }
    else {
                    /* Unresolved local var: usize x@[???] */
      uVar2 = POPCOUNT(local_c0) + 7 + POPCOUNT(local_b0) + POPCOUNT(local_a8) + POPCOUNT(local_a0)
              + POPCOUNT(local_98) + POPCOUNT(local_90) + POPCOUNT(local_88) + POPCOUNT(local_80) +
              POPCOUNT(local_78) + POPCOUNT(local_70) + POPCOUNT(local_68) + POPCOUNT(local_60) +
              POPCOUNT(local_58) + POPCOUNT(local_50) + POPCOUNT(local_48) & 0x3ff;
      uVar4 = 0x80;
      if (uVar2 < 0x80) {
        uVar4 = uVar2;
      }
    }
    bVar1 = (in_cr5 >> 3 & 1) == (in_cr5 >> 3 & 1);
    uVar2 = (ulong)global.cpu_count;
    if (uVar2 == 0) {
      if (in_RESERVE != '\0') {
        global.cpu_count = storeWordConditionalIndexed(uVar4,0x1039100,0x8000);
      }
    }
    else {
      bVar1 = false;
    }
    if (bVar1) {
      uVar2 = uVar4;
    }
  }
  return uVar2;
}

