
void sqlite3VdbeSetP4KeyInfo(long param_1)

{
  long lVar1;
  long lVar2;
  long *plVar3;
  
  plVar3 = *(long **)(param_1 + 0x10);
  lVar1 = sqlite3KeyInfoOfIndex();
  if (lVar1 != 0) {
    if (*(char *)(*plVar3 + 99) == '\0') {
      lVar2 = plVar3[0x12] + (long)(int)plVar3[0x13] * 0x18;
      *(undefined1 *)(lVar2 + -0x17) = 0xf7;
      *(long *)(lVar2 + -8) = lVar1;
    }
    else if (*(long *)(*plVar3 + 0x2f8) == 0) {
      sqlite3KeyInfoUnref();
      return;
    }
  }
  return;
}

