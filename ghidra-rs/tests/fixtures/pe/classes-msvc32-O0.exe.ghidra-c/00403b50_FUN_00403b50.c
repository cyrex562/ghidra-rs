
void __thiscall FUN_00403b50(void *this,undefined1 *param_1)

{
  void *_Dst;
  void *_Src;
  undefined1 local_5;
  
  _Dst = (void *)FUN_004021d0(this);
  _Src = (void *)FUN_004021d0(param_1);
  memcpy(_Dst,_Src,0x18);
  *(undefined4 *)(param_1 + 0x10) = 0;
  *(undefined4 *)(param_1 + 0x14) = 0xf;
  FUN_00403390();
  local_5 = 0;
  FUN_00403ee0(param_1,&local_5);
  return;
}

