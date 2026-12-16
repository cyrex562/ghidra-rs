
void pad(FILE_conflict *f,char c,int w,int l,int fl)

{
  undefined7 in_register_00000020;
  uint len;
  int iVar1;
  uint l_00;
  byte in_cr0;
  byte in_cr1;
  byte in_cr2;
  byte bVar2;
  byte in_cr3;
  byte unaff_cr4;
  byte in_cr5;
  byte in_cr6;
  byte in_cr7;
  u8 auStack_118 [256];
  uint local_18;
  
                    /* Unresolved local var: char[256] pad@[???] */
  local_18 = (uint)(in_cr0 & 0xf) << 0x1c | (uint)(in_cr1 & 0xf) << 0x18 |
             (uint)(in_cr2 & 0xf) << 0x14 | (uint)(in_cr3 & 0xf) << 0x10 |
             (uint)(unaff_cr4 & 0xf) << 0xc | (uint)(in_cr5 & 0xf) << 8 | (uint)(in_cr6 & 0xf) << 4
             | (uint)(in_cr7 & 0xf);
  if ((l < w) && ((fl & 0x12000U) == 0)) {
    l_00 = w - l;
    bVar2 = (l_00 < 0x100) << 3;
    len = l_00;
    if (l_00 >= 0x100) {
      len = 0x100;
    }
    fastMemset(auStack_118,(c_int)CONCAT71(in_register_00000020,c),len);
    if (!(bool)(bVar2 >> 3 & 1)) {
      iVar1 = ((w - l) - 0x100U >> 8) + 1;
      do {
        if ((f->flags & 0x20) == 0) {
          __fwritex(auStack_118,0x100,(FILE *)f);
        }
        iVar1 = iVar1 + -1;
        l_00 = l_00 - 0x100;
      } while (iVar1 != 0);
    }
    if ((f->flags & 0x20) == 0) {
      __fwritex(auStack_118,l_00,(FILE *)f);
    }
  }
  return;
}

