
runtime_error_conflict * __thiscall
std::runtime_error::runtime_error(runtime_error *this,runtime_error_conflict *param_1)

{
  runtime_error_conflict *prVar1;
  
  this->_padding_ = (longlong)&PTR__runtime_error_140055760;
  prVar1 = *(runtime_error_conflict **)(param_1 + 8);
  (this->__imp_).__imp_ = (char *)prVar1;
  LOCK();
  *(int *)(prVar1 + -8) = *(int *)(prVar1 + -8) + 1;
  UNLOCK();
  return prVar1;
}

