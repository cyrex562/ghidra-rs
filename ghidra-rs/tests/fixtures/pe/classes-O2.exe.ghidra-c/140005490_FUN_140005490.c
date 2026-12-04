
longlong FUN_140005490(void)

{
  longlong *plVar1;
  longlong lVar2;
  
  plVar1 = (longlong *)FUN_140036100();
  if (((plVar1 == (longlong *)0x0) || (lVar2 = *plVar1, lVar2 == 0)) ||
     (*(ulonglong *)(lVar2 + 0x60) >> 8 != 0x434c4e47432b2b)) {
    lVar2 = 0;
  }
  else {
    if ((char)*(ulonglong *)(lVar2 + 0x60) == '\x01') {
      lVar2 = *(longlong *)(lVar2 + 8) + -0xa0;
    }
    LOCK();
    *(longlong *)(lVar2 + 8) = *(longlong *)(lVar2 + 8) + 1;
    UNLOCK();
    lVar2 = lVar2 + 0xa0;
  }
  return lVar2;
}

