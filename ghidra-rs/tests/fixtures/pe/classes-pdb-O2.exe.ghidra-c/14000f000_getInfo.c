
void __thiscall
libunwind::UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64>::getInfo
          (UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64> *this,
          unw_proc_info_t *param_1)

{
  ulong64 uVar1;
  ulong64 uVar2;
  ulong64 uVar3;
  ulong64 uVar4;
  ulong64 uVar5;
  ulong64 uVar6;
  ulong64 uVar7;
  uint uVar8;
  
  if (this->_unwindInfoMissing == true) {
    param_1->format = 0;
    param_1->unwind_info_size = 0;
    param_1->unwind_info = 0;
    param_1->gp = 0;
    param_1->flags = 0;
    param_1->lsda = 0;
    param_1->handler = 0;
    param_1->start_ip = 0;
    param_1->end_ip = 0;
    param_1->extra = 0;
    return;
  }
  param_1->extra = (this->_info).extra;
  uVar1 = (this->_info).start_ip;
  uVar2 = (this->_info).end_ip;
  uVar3 = (this->_info).lsda;
  uVar4 = (this->_info).handler;
  uVar5 = (this->_info).gp;
  uVar6 = (this->_info).flags;
  uVar8 = (this->_info).unwind_info_size;
  uVar7 = (this->_info).unwind_info;
  param_1->format = (this->_info).format;
  param_1->unwind_info_size = uVar8;
  param_1->unwind_info = uVar7;
  param_1->gp = uVar5;
  param_1->flags = uVar6;
  param_1->lsda = uVar3;
  param_1->handler = uVar4;
  param_1->start_ip = uVar1;
  param_1->end_ip = uVar2;
  return;
}

