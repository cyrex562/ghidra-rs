
logic_error_conflict * __thiscall std::logic_error::logic_error(logic_error *this,char *param_1)

{
  ulong64 uVar1;
  ulong64 *puVar2;
  logic_error_conflict *plVar3;
  
  this->_padding_ = (longlong)&PTR__logic_error_140055738;
  uVar1 = strlen(param_1);
  puVar2 = operator_new(uVar1 + 0x19);
  *puVar2 = uVar1;
  puVar2[1] = uVar1;
  *(undefined4 *)(puVar2 + 2) = 0;
  plVar3 = (logic_error_conflict *)memcpyFast((uchar *)(puVar2 + 3),(uchar *)param_1,uVar1 + 1);
  (this->__imp_).__imp_ = (char *)(puVar2 + 3);
  return plVar3;
}

