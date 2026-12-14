
____u8 __memmove_chk(____u8 dest,____const_u8 src,usize n,usize dest_n)

{
  bool bVar1;
  undefined4 uVar2;
  uint uVar3;
  ____u8 puVar4;
  ____const_u8 puVar5;
  int iVar6;
  int in_t9;
  
  puVar4 = (____u8)(in_t9 + 0x748e4);
  if (n <= dest_n) {
    memmoveFast(dest,src,n);
    return dest;
  }
  trap(0);
  if (n <= dest_n) {
    if (n < 0x10) {
      if (3 < n) {
        *(undefined4 *)dest = *(undefined4 *)src;
        iVar6 = n - 4;
        uVar3 = n >> 1 & 4;
        *(undefined4 *)(dest + uVar3) = *(undefined4 *)(src + uVar3);
        *(undefined4 *)(dest + (iVar6 - uVar3)) = *(undefined4 *)(src + (iVar6 - uVar3));
        *(undefined4 *)(dest + iVar6) = *(undefined4 *)(src + iVar6);
        return dest;
      }
      if (n != 0) {
        *dest = *src;
        dest[n >> 1] = src[n >> 1];
        dest[n - 1] = src[n - 1];
        return dest;
      }
    }
    else {
      iVar6 = 4 - ((uint)src & 3);
      puVar5 = src + iVar6;
      puVar4 = dest + iVar6;
      *(undefined4 *)dest = *(undefined4 *)src;
      do {
        uVar2 = *(undefined4 *)puVar5;
        puVar5 = puVar5 + 4;
        *(undefined4 *)puVar4 = uVar2;
        puVar4 = puVar4 + 4;
      } while (puVar5 != src + ((n - iVar6 & 0xfffffffc) - ((uint)src & 3)) + 4);
      *(undefined4 *)(dest + (n - 4)) = *(undefined4 *)(src + (n - 4));
    }
    return dest;
  }
  trap(0);
  if (dest_n != 0) {
    puVar4 = dest;
    do {
      if (*puVar4 == 0) goto LAB_0002f49c;
      dest_n = dest_n - 1;
      puVar4 = puVar4 + 1;
    } while (dest_n != 0);
  }
  trap(0);
LAB_0002f49c:
  if (n != 0) {
    uVar3 = 0;
    do {
      if (src[uVar3] == 0) goto LAB_0002f4f0;
      puVar4[uVar3] = src[uVar3];
      bVar1 = dest_n - 1 != uVar3;
      uVar3 = uVar3 + 1;
    } while ((bVar1) && (uVar3 < n));
    if (dest_n != uVar3) goto LAB_0002f4f0;
    trap(0);
  }
  uVar3 = 0;
LAB_0002f4f0:
  puVar4[uVar3] = 0;
  return dest;
}

