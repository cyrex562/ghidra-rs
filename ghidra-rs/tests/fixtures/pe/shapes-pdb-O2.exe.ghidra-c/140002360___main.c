
void __cdecl __main(void)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  
  if (DAT_14003814c != '\0') {
    return;
  }
  DAT_14003814c = 1;
  uVar2 = 0xffffffff;
  do {
    uVar1 = uVar2 + 2;
    uVar2 = uVar2 + 1;
  } while ((&__CTOR_LIST__)[uVar1] != 0);
  if (uVar2 != 0) {
    uVar3 = (ulonglong)uVar2;
    do {
      uVar3 = uVar3 - 1;
      (*(code *)(&DAT_140033640)[uVar3])();
    } while ((int)uVar3 != 0);
  }
  atexit(__do_global_dtors);
  return;
}

