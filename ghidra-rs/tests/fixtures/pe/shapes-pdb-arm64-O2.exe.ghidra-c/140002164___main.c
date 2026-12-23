
void __main(void)

{
  uint uVar1;
  uint uVar2;
  undefined8 *puVar3;
  
  if ((DAT_14003014c & 1) != 0) {
    return;
  }
  DAT_14003014c = 1;
  uVar2 = 0xffffffff;
  do {
    uVar1 = uVar2 + 2;
    uVar2 = uVar2 + 1;
  } while ((&__CTOR_LIST__)[uVar1] != 0);
  if (uVar2 != 0) {
    puVar3 = &__CTOR_LIST__ + uVar2;
    do {
      uVar2 = uVar2 - 1;
      (*(code *)*puVar3)();
      puVar3 = puVar3 + -1;
    } while (uVar2 != 0);
  }
  atexit(__do_global_dtors);
  return;
}

