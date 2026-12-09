
basic_string<char,std::char_traits<char>,std::allocator<char>_> * __thiscall
FUN_00401fb0(void *this,void *param_1,uint param_2)

{
  int iVar1;
  undefined4 *puVar2;
  undefined1 local_5;
  
  iVar1 = *(int *)((int)this + 0x10);
  if ((uint)(*(int *)((int)this + 0x14) - iVar1) < param_2) {
    this = FUN_00402760(this,param_2,0,param_1,param_2);
  }
  else {
    *(uint *)((int)this + 0x10) = iVar1 + param_2;
    puVar2 = Myptr(this);
    FUN_004028a0((void *)((int)puVar2 + iVar1),param_1,param_2);
    local_5 = 0;
    FUN_00403ee0((undefined1 *)(iVar1 + param_2 + (int)puVar2),&local_5);
  }
  return this;
}

