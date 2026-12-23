
runtime_error_conflict * __thiscall
std::runtime_error::runtime_error
          (runtime_error *this,
          basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *param_1)

{
  ulong64 uVar1;
  ulong64 *puVar2;
  runtime_error_conflict *prVar3;
  uchar *puVar4;
  
  this->_padding_ = (longlong)&PTR__runtime_error_140055760;
  if (((byte)(param_1->field0_0x0).__padding1_917_ & 1) == 0) {
    puVar4 = (uchar *)((longlong)&(param_1->field0_0x0).__rep_ + 1);
  }
  else {
    puVar4 = *(uchar **)((longlong)&(param_1->field0_0x0).__rep_ + 0x10);
  }
  uVar1 = strlen((schar *)puVar4);
  puVar2 = operator_new(uVar1 + 0x19);
  *puVar2 = uVar1;
  puVar2[1] = uVar1;
  *(undefined4 *)(puVar2 + 2) = 0;
  prVar3 = (runtime_error_conflict *)memcpyFast((uchar *)(puVar2 + 3),puVar4,uVar1 + 1);
  (this->__imp_).__imp_ = (char *)(puVar2 + 3);
  return prVar3;
}

