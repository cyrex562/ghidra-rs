
____u8 __memset_chk(____u8 dest,c_int c,usize n,usize dest_n)

{
  u8 uVar1;
  undefined8 in_r0;
  undefined4 in_register_00000018;
  int iVar2;
  short sVar4;
  undefined4 uVar3;
  undefined4 in_register_00000028;
  undefined4 in_register_00000030;
  undefined4 *puVar6;
  ulonglong uVar5;
  ulonglong in_r7;
  longlong lVar7;
  uint uVar8;
  longlong lVar9;
  ulonglong in_r11;
  undefined8 in_LR;
  ulonglong uVar10;
  ulonglong uVar11;
  
  uVar5 = CONCAT44(in_register_00000030,dest_n);
  uVar11 = CONCAT44(in_register_00000028,n);
  lVar7 = CONCAT44(in_register_00000018,dest);
  if (n <= dest_n) {
                    /* Unresolved local var: u8 b@[???]
                       Unresolved local var: u8 * d@[???] */
    if (n < 9) {
      if (n != 0) {
        if (n < 3) {
                    /* Unresolved local var: u8 splatted@[DW_OP_breg4(r4): 0; DW_OP_stack_value] */
          *dest = (u8)c;
                    /* Unresolved local var: u8 splatted@[DW_OP_breg4(r4): 0; DW_OP_stack_value] */
          dest[n - 1] = (u8)c;
          return dest;
        }
        if (n < 5) {
                    /* Unresolved local var: u16 splatted@[???] */
          sVar4 = (short)(c & 0xffU) * 0x101;
          *(short *)dest = sVar4;
                    /* Unresolved local var: u16 splatted@[DW_OP_reg4(r4)] */
          *(short *)(dest + (n - 2)) = sVar4;
          return dest;
        }
                    /* Unresolved local var: u32 splatted@[???] */
        iVar2 = (c & 0xffU) * 0x1010101;
        *(int *)dest = iVar2;
                    /* Unresolved local var: u32 splatted@[DW_OP_reg4(r4)] */
        *(int *)(dest + (n - 4)) = iVar2;
        return dest;
      }
    }
    else {
                    /* Unresolved local var: usize i@[???]
                       Unresolved local var: u32 splatted@[???] */
      uVar5 = ZEXT48(dest) & 0xfffffffc;
      iVar2 = (c & 0xffU) * 0x1010101;
      *(int *)dest = iVar2;
      uVar10 = (((lVar7 + uVar11) - uVar5) - 5 & 0xffffffff) >> 2;
      do {
                    /* Unresolved local var: u32 splatted@[DW_OP_reg5(r5)] */
        uVar5 = uVar5 + 4;
        *(int *)uVar5 = iVar2;
        uVar10 = uVar10 - 1;
      } while (uVar10 != 0);
                    /* Unresolved local var: u32 splatted@[DW_OP_reg5(r5)] */
      *(int *)((int)(lVar7 + uVar11) + -4) = iVar2;
    }
    return dest;
  }
  trapWord(0x1f,in_r0,in_r0);
  if (n <= dest_n) {
    memmoveFast(dest,(____u8)c,n);
    return dest;
  }
  trapWord(0x1f,in_LR,in_LR);
  if (n <= dest_n) {
    if (n < 0x10) {
      if (n < 4) {
        if (n != 0) {
          *dest = *(u8 *)c;
          uVar1 = *(u8 *)(c + n + -1);
          dest[n >> 1] = *(u8 *)(c + (n >> 1));
          dest[n - 1] = uVar1;
        }
        return dest;
      }
      uVar8 = n >> 1 & 4;
      uVar3 = *(undefined4 *)(c + uVar8);
      *(undefined4 *)dest = *(undefined4 *)c;
      *(undefined4 *)(dest + uVar8) = uVar3;
      uVar3 = *(undefined4 *)(c + n + -4);
      *(undefined4 *)(dest + (n - uVar8) + -4) = *(undefined4 *)(c + (n - uVar8) + -4);
    }
    else {
      puVar6 = (undefined4 *)(c & 0xfffffffc);
      *(undefined4 *)dest = *(undefined4 *)c;
      uVar11 = ((((ulonglong)(uint)c & 3) + uVar11) - 4 & 0xffffffff) >> 2;
      lVar7 = lVar7 - ((ulonglong)(uint)c & 3);
      do {
        puVar6 = puVar6 + 1;
        lVar7 = lVar7 + 4;
        *(undefined4 *)lVar7 = *puVar6;
        uVar11 = uVar11 - 1;
      } while (uVar11 != 0);
      uVar3 = *(undefined4 *)(c + n + -4);
    }
    *(undefined4 *)(dest + (n - 4)) = uVar3;
    return dest;
  }
  trapWord(0x1f,in_LR,in_LR);
  if (dest_n != 0) {
    lVar9 = lVar7 + -1;
    in_r11 = 0;
    in_r7 = uVar5;
    uVar10 = uVar5;
    do {
      lVar9 = lVar9 + 1;
      if (*(char *)lVar9 == '\0') goto LAB_00044528;
      in_r7 = in_r7 - 1;
      in_r11 = in_r11 + 1;
      uVar10 = uVar10 - 1;
    } while (uVar10 != 0);
  }
  while( true ) {
    trapWord(0x1f,in_LR,in_LR);
LAB_00044528:
    iVar2 = 0;
    if ((uVar11 & 0xffffffff) == 0) break;
    uVar10 = uVar11 - 1;
    if ((~in_r11 + uVar5 & 0xffffffff) <= (uVar11 - 1 & 0xffffffff)) {
      uVar10 = ~in_r11 + uVar5;
    }
    c = c + -1;
    uVar11 = (lVar7 + in_r11) - 1;
    lVar9 = uVar10 + 1;
    iVar2 = 0;
    do {
      c = c + 1;
      uVar5 = (ulonglong)*(byte *)c;
      if (uVar5 == 0) goto LAB_00044590;
      *(byte *)((int)uVar11 + 1) = *(byte *)c;
      uVar11 = uVar11 + 1;
      in_r7 = in_r7 - 1;
      iVar2 = iVar2 + 1;
      lVar9 = lVar9 + -1;
    } while (lVar9 != 0);
    if ((in_r7 & 0xffffffff) != 0) break;
  }
LAB_00044590:
  *(undefined1 *)((int)(lVar7 + in_r11) + iVar2) = 0;
  return dest;
}

