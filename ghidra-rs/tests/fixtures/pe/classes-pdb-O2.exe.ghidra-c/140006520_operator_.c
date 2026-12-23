
runtime_error_conflict * __thiscall
std::runtime_error::operator=(runtime_error *this,runtime_error_conflict *param_1)

{
  int *piVar1;
  char *pcVar2;
  char *pcVar3;
  
  pcVar2 = (this->__imp_).__imp_;
  pcVar3 = *(char **)(param_1 + 8);
  (this->__imp_).__imp_ = pcVar3;
  LOCK();
  piVar1 = (int *)(pcVar3 + -8);
  *piVar1 = *piVar1 + 1;
  UNLOCK();
  LOCK();
  piVar1 = (int *)(pcVar2 + -8);
  *piVar1 = *piVar1 + -1;
  UNLOCK();
  if (*piVar1 < 0) {
    operator_delete(pcVar2 + -0x18);
  }
  return (runtime_error_conflict *)this;
}

