
void free(____align_8__u8 opt_old_base)

{
  undefined1 uVar1;
  ulong *puVar2;
  int iVar5;
  undefined1 *puVar3;
  long lVar4;
  uint uVar6;
  long lVar7;
  ulong uVar8;
  long in_r12;
  long in_r13;
  ulong uVar9;
  ____align_8__u8 puVar10;
  long in_LR;
  
                    /* Unresolved local var: u8 * old_base@[???]
                       Unresolved local var: c.malloc.Header old_header@[???]
                       Unresolved local var: u58 old_size@[???]
                       Unresolved local var: mem.Alignment old_alignment@[???]
                       Unresolved local var: usize old_alignment_bytes@[???]
                       Unresolved local var: u8 * old_ptr@[???] */
  if (opt_old_base != (____align_8__u8)0x0) {
    uVar9 = *(ulong *)(opt_old_base + -8) & 0x3f;
    puVar10 = opt_old_base + -(1L << uVar9);
    lVar7 = (1L << uVar9) + (*(ulong *)(opt_old_base + -8) >> 6);
    uVar8 = 0x40U - LZCOUNT(lVar7 + -1) & 0x7f;
    if (uVar9 < uVar8) {
      uVar9 = uVar8;
    }
    uVar8 = uVar9 - 3;
    if (uVar9 < (uVar8 & 0xffffffff)) {
      uVar8 = 0;
    }
    if (0xe < (uVar8 & 0xffffffff)) {
      uVar9 = *(ulong *)(in_r12 + 0x29ad8);
      if (uVar9 == 0) {
        uVar8 = FUN_01017844(0x1e);
        uVar9 = uVar8 & ~((long)uVar8 >> 0x3f);
        if ((long)uVar8 < 1) {
          uVar9 = 0x40000;
        }
        *(ulong *)(in_r12 + 0x29ad8) = uVar9;
      }
      iVar5 = FUN_01017d10(puVar10,(lVar7 + uVar9) - 1 & -uVar9);
      if (iVar5 == -1) {
        __errno_location();
      }
      return;
    }
    uVar9 = (ulong)*(uint *)(in_r13 + -0x7000);
    lVar7 = in_r12 + 0x21a50 + uVar9 * 0x100;
    puVar3 = (undefined1 *)(lVar7 + 0xf0);
    puVar2 = (ulong *)(puVar3 + in_LR);
    if ((*puVar2 & 0xffffffff) == 0) {
      uVar1 = StoreByteConditionalIndexed(1,0,puVar3);
      *puVar3 = uVar1;
      sync(1);
    }
    else {
      uVar6 = FUN_010170a8();
      do {
        uVar9 = (uVar9 + 1) -
                (long)(int)((uVar9 + 1 & 0xffffffff) / (ulong)uVar6) * (long)(int)uVar6;
        lVar7 = in_r12 + 0x21a50 + (uVar9 * 0x100 & 0xffffffff00);
        puVar3 = (undefined1 *)(lVar7 + 0xf0);
        puVar2 = (ulong *)((long)puVar2 + (long)puVar3);
      } while ((*puVar2 & 0xffffffff) != 0);
      uVar1 = StoreByteConditionalIndexed(1,0,puVar3);
      *puVar3 = uVar1;
      sync(1);
      *(int *)(in_r13 + -0x7000) = (int)uVar9;
    }
    lVar4 = lVar7 + (uVar8 & 0xffffffff) * 8;
    *(undefined8 *)puVar10 = *(undefined8 *)(lVar4 + 0x78);
    *(____align_8__u8 *)(lVar4 + 0x78) = puVar10;
    sync(1);
    *(undefined1 *)(lVar7 + 0xf0) = 0;
  }
  return;
}

