
void * __thiscall FUN_00402e90(void *this,int param_1,long param_2)

{
  void *local_10;
  undefined1 *puStack_c;
  undefined4 local_8;
  
  local_8 = 0xffffffff;
  puStack_c = &LAB_004057ad;
  local_10 = ExceptionList;
  ExceptionList = &local_10;
  CancellationTokenRegistration_TaskProc(this,1,param_1,param_1 + 1);
  local_8 = 0;
  Concurrency::scheduler_resource_allocation_error::scheduler_resource_allocation_error
            ((scheduler_resource_allocation_error *)((int)this + 0x10),(char *)0x2,param_2);
  ExceptionList = local_10;
  return this;
}

