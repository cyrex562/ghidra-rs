
u8 * __strncpy_chk(u8 *dest,u8 *src,usize n,usize dest_n)

{
  code *pcVar1;
  u8 *puVar2;
  int iVar3;
  uint uVar4;
  
                    /* Unresolved local var: usize i@[???] */
  if (dest_n < n) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)software_udf(0xfdee,0x2898c);
    (*pcVar1)();
  }
  uVar4 = 0;
  if (n != 0) {
    while (src[uVar4] != 0) {
      dest[uVar4] = src[uVar4];
      uVar4 = uVar4 + 1;
      if (n == uVar4) {
        return dest;
      }
    }
  }
  if (n <= uVar4) {
    return dest;
  }
  iVar3 = n - uVar4;
  puVar2 = dest + uVar4;
  do {
    *puVar2 = 0;
    iVar3 = iVar3 + -1;
    puVar2 = puVar2 + 1;
  } while (iVar3 != 0);
  return dest;
}

