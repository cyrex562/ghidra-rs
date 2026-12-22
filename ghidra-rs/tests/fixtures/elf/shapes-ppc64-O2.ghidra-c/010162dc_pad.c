
void pad(FILE *f,char c,wchar_t w,wchar_t l,wchar_t fl)

{
  uint uVar1;
  long in_r12;
  uint uVar2;
  long lVar3;
  long alStack_128 [32];
  
                    /* Unresolved local var: char[256] pad@[???] */
  if (l < w && (fl & 0x12000U) == 0) {
    uVar2 = w - l;
    uVar1 = 0x100;
    if (uVar2 < 0x100) {
      uVar1 = uVar2;
    }
    fastMemset((____u8)alStack_128,(int)c,(ulong)uVar1);
    if (uVar2 >= 0x100) {
      lVar3 = (ulong)((uint)((w - l) - 0x100U) >> 8) + 1;
      do {
        if ((f->flags & 0x20) == 0) {
          alStack_128[0] = in_r12 + 0x1a26c;
          FUN_010167d0(alStack_128,0x100,f);
        }
        lVar3 = lVar3 + -1;
        uVar2 = uVar2 - 0x100;
      } while (lVar3 != 0);
    }
    if ((f->flags & 0x20) == 0) {
      alStack_128[0] = in_r12 + 0x1a26c;
      FUN_010167d0(alStack_128,uVar2,f);
    }
  }
  return;
}

