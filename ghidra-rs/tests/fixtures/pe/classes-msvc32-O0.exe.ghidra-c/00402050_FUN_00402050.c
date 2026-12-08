
void __thiscall FUN_00402050(void *this,void *param_1,uint param_2)

{
  uint uVar1;
  void *pvVar2;
  int iVar3;
  undefined1 *puVar4;
  uint local_20;
  allocator<char> *local_1c;
  undefined4 local_18;
  basic_string<char,std::char_traits<char>,std::allocator<char>_> *local_14;
  void *local_10;
  undefined1 local_8;
  undefined1 local_7;
  undefined1 local_6;
  undefined1 local_5;
  
  local_14 = this;
  local_10 = this;
  uVar1 = std::basic_string<char,std::char_traits<char>,std::allocator<char>_>::max_size(this);
  if (uVar1 < param_2) {
    FUN_00403df0();
  }
  local_1c = (allocator<char> *)FUN_00403a50(local_14);
  local_8 = FUN_00402550();
  FUN_00403060(&local_5);
  if (param_2 < 0x10) {
    *(uint *)((int)local_10 + 0x10) = param_2;
    *(undefined4 *)((int)local_10 + 0x14) = 0xf;
    FUN_00402880(local_10,param_1,param_2);
    local_6 = 0;
    FUN_00403ee0((undefined1 *)((int)local_10 + param_2),&local_6);
    FUN_00403390();
  }
  else {
    uVar1 = std::basic_string<char,std::char_traits<char>,std::allocator<char>_>::max_size(local_14)
    ;
    local_20 = std::basic_string<char,std::char_traits<char>,std::allocator<char>_>::
               _Calculate_growth(param_2,0xf,uVar1);
    local_18 = FUN_00401f10(local_1c,&local_20);
    _Construct_in_place<>(local_10,&local_18);
    *(uint *)((int)local_10 + 0x10) = param_2;
    *(uint *)((int)local_10 + 0x14) = local_20;
    uVar1 = param_2;
    pvVar2 = (void *)FUN_004021d0(local_18);
    FUN_00402880(pvVar2,param_1,uVar1);
    local_7 = 0;
    puVar4 = &local_7;
    iVar3 = FUN_004021d0(local_18);
    FUN_00403ee0((undefined1 *)(iVar3 + param_2),puVar4);
    FUN_00403390();
  }
  return;
}

