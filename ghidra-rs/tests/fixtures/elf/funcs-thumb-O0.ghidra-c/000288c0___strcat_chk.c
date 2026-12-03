
u8 * __strcat_chk(u8 *dest,u8 *src,usize dest_n)

{
  code *pcVar1;
  int iVar2;
  usize uVar3;
  
                    /* Unresolved local var: usize avail@[???]
                       Unresolved local var: usize dest_end@[???]
                       Unresolved local var: usize i@[???] */
  if (dest_n != 0) {
    uVar3 = 0;
    do {
      if (dest[uVar3] == 0) {
        iVar2 = 0;
        do {
          if (src[-iVar2] == 0) {
            dest[uVar3 - iVar2] = 0;
            return dest;
          }
          dest[uVar3 - iVar2] = src[-iVar2];
          iVar2 = iVar2 + -1;
        } while (uVar3 - dest_n != iVar2);
        break;
      }
      uVar3 = uVar3 + 1;
    } while (uVar3 != dest_n);
  }
                    /* WARNING: Does not return */
  pcVar1 = (code *)software_udf(0xfdee,0x2891c);
  (*pcVar1)();
}

