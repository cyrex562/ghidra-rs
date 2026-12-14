
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

uint * __chk_fail(void)

{
  undefined1 uVar1;
  undefined1 uVar2;
  int iVar3;
  uint uVar4;
  uint *in_a0;
  uint *in_a1;
  uint in_a2;
  undefined4 *puVar5;
  uint uVar6;
  undefined4 uVar7;
  undefined4 *puVar8;
  undefined4 uVar9;
  int iVar10;
  uint uVar11;
  undefined4 uVar12;
  
  trap(0);
  if (0xf < in_a2) {
    if (in_a1 < in_a0) {
      uVar6 = *in_a1;
      uVar7 = *(undefined4 *)((int)in_a1 + (in_a2 - 4));
      uVar4 = (uint)(in_a2 + (int)in_a0) & 0xfffffffc;
      uVar11 = uVar4 - (int)in_a0 >> 2;
      if (uVar11 != 0) {
        puVar5 = (undefined4 *)(uVar4 - 4);
        iVar3 = (int)puVar5 - (int)in_a0;
        puVar8 = (undefined4 *)((int)in_a1 + iVar3);
        do {
          uVar9 = *puVar8;
          puVar8 = puVar8 + -1;
          *puVar5 = uVar9;
          puVar5 = puVar5 + -1;
        } while (puVar8 != (undefined4 *)((int)in_a1 + iVar3 + uVar11 * -4));
      }
      *in_a0 = uVar6;
      *(undefined4 *)((int)in_a0 + (in_a2 - 4)) = uVar7;
    }
    else {
      iVar10 = 4 - ((uint)in_a1 & 3);
      uVar4 = (int)in_a1 + 3U & 3;
      iVar3 = *(int *)((undefined1 *)((int)in_a1 + 3U) + -uVar4);
      puVar5 = (undefined4 *)((int)in_a1 + iVar10);
      puVar8 = (undefined4 *)((int)in_a0 + iVar10);
      uVar6 = (uint)in_a1 & 3;
      uVar11 = *(uint *)((int)in_a1 - uVar6);
      uVar7 = *(undefined4 *)((int)in_a1 + (in_a2 - 4));
      do {
        uVar9 = *puVar5;
        puVar5 = puVar5 + 1;
        *puVar8 = uVar9;
        puVar8 = puVar8 + 1;
      } while (puVar5 != (undefined4 *)
                         ((int)in_a1 + ((in_a2 - iVar10 & 0xfffffffc) - ((uint)in_a1 & 3)) + 4));
      *(undefined4 *)((int)in_a0 + (in_a2 - 4)) = uVar7;
      *in_a0 = (iVar3 << (3 - uVar4) * 8 | 0xffffffffU >> (uVar4 + 1) * 8 & 4) &
               -1 << (4 - uVar6) * 8 | uVar11 >> uVar6 * 8;
    }
    return in_a0;
  }
  if (3 < in_a2) {
    iVar3 = in_a2 - 4;
    uVar4 = in_a2 >> 1 & 4;
    uVar12 = *(undefined4 *)((int)in_a1 + iVar3);
    uVar7 = *(undefined4 *)((int)in_a1 + (iVar3 - uVar4));
    uVar9 = *(undefined4 *)((int)in_a1 + uVar4);
    *in_a0 = *in_a1;
    *(undefined4 *)((int)in_a0 + uVar4) = uVar9;
    *(undefined4 *)((int)in_a0 + (iVar3 - uVar4)) = uVar7;
    *(undefined4 *)((int)in_a0 + iVar3) = uVar12;
    return in_a0;
  }
  if (in_a2 != 0) {
    uVar1 = *(undefined1 *)((int)in_a1 + (in_a2 - 1));
    uVar2 = *(undefined1 *)((int)in_a1 + (in_a2 >> 1));
    *(char *)in_a0 = (char)*in_a1;
    *(undefined1 *)((int)in_a0 + (in_a2 >> 1)) = uVar2;
    *(undefined1 *)((int)in_a0 + (in_a2 - 1)) = uVar1;
  }
  return in_a0;
}

