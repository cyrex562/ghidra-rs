
void FUN_1400c0350(longlong *param_1,int param_2)

{
  undefined1 (*pauVar1) [16];
  uint uVar2;
  undefined8 uVar3;
  undefined *puVar4;
  
  puVar4 = &DAT_1401068a0;
  if (param_2 == 0) {
    puVar4 = &DAT_1400fd54d;
  }
  uVar2 = (uint)(param_2 != 0) * 8 + 4;
  FUN_1400183a0(param_1,&DAT_140105bb5,2,1,puVar4,0x1400c0590,0,0,0,0,(int *)0x0);
  uVar3 = 0;
  FUN_1400183a0(param_1,&DAT_140105bb5,3,1,puVar4,0x1400c0590,0,0,0,0,(int *)0x0);
  uVar3 = CONCAT71((int7)((ulonglong)uVar3 >> 8),1);
  pauVar1 = FUN_140018730((longlong)param_1,&DAT_140105bb5,2,(uint)uVar3,'\0');
  *(uint *)(*pauVar1 + 4) = *(uint *)(*pauVar1 + 4) | uVar2;
  pauVar1 = FUN_140018730((longlong)param_1,&DAT_140105bb5,3,
                          (uint)CONCAT71((int7)((ulonglong)uVar3 >> 8),1),'\0');
  *(uint *)(*pauVar1 + 4) = *(uint *)(*pauVar1 + 4) | uVar2;
  return;
}

