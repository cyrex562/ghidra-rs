
void __cdecl FUN_00403530(void *param_1,void *param_2,size_t param_3,void *param_4,size_t param_5)

{
  undefined4 uStack_8;
  
  _Unchecked_idl0<>(param_1,param_2,param_3);
  FUN_00402880((void *)((int)param_1 + param_3),param_4,param_5);
  uStack_8 = uStack_8 & 0xffffff;
  FUN_00403ee0((undefined1 *)(param_3 + param_5 + (int)param_1),(undefined1 *)((int)&uStack_8 + 3));
  return;
}

