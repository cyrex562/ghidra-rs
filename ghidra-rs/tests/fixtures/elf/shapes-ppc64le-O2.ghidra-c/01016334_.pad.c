
void _pad(FILE *f,char c,wchar_t w,wchar_t l,wchar_t fl)

{
  uint uVar1;
  uint uVar2;
  long lVar3;
  undefined **appuStack_128 [32];
  
                    /* local function entry for global function pad at {@address 0101632c} */
  if (l < w && (fl & 0x12000U) == 0) {
    uVar2 = w - l;
    uVar1 = 0x100;
    if (uVar2 < 0x100) {
      uVar1 = uVar2;
    }
    fastMemset((____u8)appuStack_128,(int)c,(ulong)uVar1);
    if (uVar2 >= 0x100) {
      lVar3 = (ulong)((uint)((w - l) - 0x100U) >> 8) + 1;
      do {
        appuStack_128[0] = &TOC_BASE;
        if ((f->flags & 0x20) == 0) {
          ___fwritex((uchar *)appuStack_128,0x100,f);
        }
        lVar3 = lVar3 + -1;
        uVar2 = uVar2 - 0x100;
      } while (lVar3 != 0);
    }
    appuStack_128[0] = &TOC_BASE;
    if ((f->flags & 0x20) == 0) {
      ___fwritex((uchar *)appuStack_128,(ulong)uVar2,f);
    }
  }
  return;
}

