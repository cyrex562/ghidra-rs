
void __cdecl FUN_004025e0(size_t param_1)

{
  void *pvVar1;
  int iVar2;
  
  pvVar1 = malloc(param_1);
  while( true ) {
    if (pvVar1 != (void *)0x0) {
      return;
    }
    iVar2 = _callnewh(param_1);
    if (iVar2 == 0) break;
    pvVar1 = malloc(param_1);
  }
  if (param_1 != 0xffffffff) {
    FUN_00402ce0();
  }
                    /* WARNING: Subroutine does not return */
  FUN_00402d00();
}

