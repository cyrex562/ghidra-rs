
runtime_error_conflict * __thiscall
std::runtime_error::runtime_error(runtime_error *this,char *param_1)

{
  ulong64 uVar1;
  ulong64 *puVar2;
  runtime_error_conflict *prVar3;
  
  this->_padding_ = (longlong)&PTR__runtime_error_140055760;
  uVar1 = strlen(param_1);
  puVar2 = operator_new(uVar1 + 0x19);
  *puVar2 = uVar1;
  puVar2[1] = uVar1;
  *(undefined4 *)(puVar2 + 2) = 0;
  prVar3 = (runtime_error_conflict *)memcpyFast((uchar *)(puVar2 + 3),(uchar *)param_1,uVar1 + 1);
  (this->__imp_).__imp_ = (char *)(puVar2 + 3);
  return prVar3;
}

