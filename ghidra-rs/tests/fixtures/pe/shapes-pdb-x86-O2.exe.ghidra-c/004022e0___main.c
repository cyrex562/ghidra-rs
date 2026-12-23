
void __cdecl __main(void)

{
  int *piVar1;
  int iVar2;
  
  if (DAT_00442108 == '\0') {
    DAT_00442108 = '\x01';
    iVar2 = -1;
    do {
      piVar1 = &___DTOR_LIST__ + iVar2;
      iVar2 = iVar2 + 1;
    } while (*piVar1 != 0);
    for (; iVar2 != 0; iVar2 = iVar2 + -1) {
      (*(code *)(&___CTOR_LIST__)[iVar2])();
    }
    atexit(__do_global_dtors);
  }
  return;
}

