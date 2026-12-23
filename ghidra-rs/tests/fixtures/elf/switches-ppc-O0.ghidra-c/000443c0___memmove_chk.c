
____u8 __memmove_chk(____u8 dest,____const_u8 src,usize n,usize dest_n)

{
  u8 uVar1;
  undefined4 in_register_00000018;
  undefined4 uVar2;
  undefined4 in_register_00000028;
  undefined4 in_register_00000030;
  undefined4 *puVar4;
  ulonglong uVar3;
  ulonglong in_r7;
  longlong lVar5;
  uint uVar6;
  longlong lVar7;
  int iVar8;
  ulonglong in_r11;
  undefined8 in_LR;
  ulonglong uVar9;
  ulonglong uVar10;
  
  uVar3 = CONCAT44(in_register_00000030,dest_n);
  uVar9 = CONCAT44(in_register_00000028,n);
  lVar5 = CONCAT44(in_register_00000018,dest);
  if (n <= dest_n) {
    memmoveFast(dest,src,n);
    return dest;
  }
  trapWord(0x1f,in_LR,in_LR);
  if (n <= dest_n) {
    if (n < 0x10) {
      if (n < 4) {
        if (n != 0) {
          *dest = *src;
          uVar1 = src[n - 1];
          dest[n >> 1] = src[n >> 1];
          dest[n - 1] = uVar1;
        }
        return dest;
      }
      uVar6 = n >> 1 & 4;
      uVar2 = *(undefined4 *)(src + uVar6);
      *(undefined4 *)dest = *(undefined4 *)src;
      *(undefined4 *)(dest + uVar6) = uVar2;
      uVar2 = *(undefined4 *)(src + (n - 4));
      *(undefined4 *)(dest + (n - uVar6) + -4) = *(undefined4 *)(src + (n - uVar6) + -4);
    }
    else {
      puVar4 = (undefined4 *)((uint)src & 0xfffffffc);
      *(undefined4 *)dest = *(undefined4 *)src;
      uVar9 = (((ZEXT48(src) & 3) + uVar9) - 4 & 0xffffffff) >> 2;
      lVar5 = lVar5 - (ZEXT48(src) & 3);
      do {
        puVar4 = puVar4 + 1;
        lVar5 = lVar5 + 4;
        *(undefined4 *)lVar5 = *puVar4;
        uVar9 = uVar9 - 1;
      } while (uVar9 != 0);
      uVar2 = *(undefined4 *)(src + (n - 4));
    }
    *(undefined4 *)(dest + (n - 4)) = uVar2;
    return dest;
  }
  trapWord(0x1f,in_LR,in_LR);
  if (dest_n != 0) {
    lVar7 = lVar5 + -1;
    in_r11 = 0;
    in_r7 = uVar3;
    uVar10 = uVar3;
    do {
      lVar7 = lVar7 + 1;
      if (*(char *)lVar7 == '\0') goto LAB_00044528;
      in_r7 = in_r7 - 1;
      in_r11 = in_r11 + 1;
      uVar10 = uVar10 - 1;
    } while (uVar10 != 0);
  }
  while( true ) {
    trapWord(0x1f,in_LR,in_LR);
LAB_00044528:
    iVar8 = 0;
    if ((uVar9 & 0xffffffff) == 0) break;
    uVar10 = uVar9 - 1;
    if ((~in_r11 + uVar3 & 0xffffffff) <= (uVar9 - 1 & 0xffffffff)) {
      uVar10 = ~in_r11 + uVar3;
    }
    src = src + -1;
    uVar9 = (lVar5 + in_r11) - 1;
    lVar7 = uVar10 + 1;
    iVar8 = 0;
    do {
      src = src + 1;
      uVar3 = (ulonglong)*src;
      if (uVar3 == 0) goto LAB_00044590;
      *(u8 *)((int)uVar9 + 1) = *src;
      uVar9 = uVar9 + 1;
      in_r7 = in_r7 - 1;
      iVar8 = iVar8 + 1;
      lVar7 = lVar7 + -1;
    } while (lVar7 != 0);
    if ((in_r7 & 0xffffffff) != 0) break;
  }
LAB_00044590:
  *(undefined1 *)((int)(lVar5 + in_r11) + iVar8) = 0;
  return dest;
}

