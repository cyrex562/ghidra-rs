
void FUN_140004d70(longlong param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4)

{
  void *pvVar1;
  code *pcVar2;
  undefined1 (*pauVar3) [16];
  size_t sVar4;
  size_t _Size;
  size_t _Alignment;
  
  _Size = param_1 + (ulonglong)(param_1 == 0);
  _Alignment = 8;
  if (8 < param_2) {
    _Alignment = param_2;
  }
  sVar4 = _Alignment;
  pvVar1 = _aligned_malloc(_Size,_Alignment);
  while( true ) {
    if (pvVar1 != (void *)0x0) {
      return;
    }
    pcVar2 = (code *)FUN_1400031d0();
    if (pcVar2 == (code *)0x0) break;
    (*pcVar2)();
    sVar4 = _Alignment;
    pvVar1 = _aligned_malloc(_Size,_Alignment);
  }
  pauVar3 = FUN_140004f20(8,sVar4,param_3,param_4);
  FUN_140003080((undefined8 *)pauVar3);
                    /* WARNING: Subroutine does not return */
  FUN_140005180((longlong)pauVar3,&PTR_PTR_140055210,FUN_140003030,param_4);
}

