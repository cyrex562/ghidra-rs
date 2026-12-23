
void __thiscall std::runtime_error::~runtime_error(runtime_error *this)

{
  int *piVar1;
  char *pcVar2;
  
  this->_padding_ = (longlong)&PTR__runtime_error_140055760;
  pcVar2 = (this->__imp_).__imp_;
  LOCK();
  piVar1 = (int *)(pcVar2 + -8);
  *piVar1 = *piVar1 + -1;
  UNLOCK();
  if (*piVar1 < 0) {
    operator_delete(pcVar2 + -0x18);
  }
  exception::~exception((exception *)this);
  operator_delete(this);
  return;
}

