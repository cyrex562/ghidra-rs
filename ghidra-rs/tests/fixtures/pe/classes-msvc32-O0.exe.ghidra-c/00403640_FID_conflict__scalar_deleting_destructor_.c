
/* Library Function - Multiple Matches With Different Base Names
    public: virtual void * __thiscall Concurrency::details::RealizedChore::`scalar deleting
   destructor'(unsigned int)
    public: virtual void * __thiscall std::regex_error::`scalar deleting destructor'(unsigned int)
    public: virtual void * __thiscall Concurrency::scheduler_resource_allocation_error::`scalar
   deleting destructor'(unsigned int)
    public: virtual void * __thiscall Concurrency::scheduler_worker_creation_error::`scalar deleting
   destructor'(unsigned int)
   
   Libraries: Visual Studio 2015, Visual Studio 2017, Visual Studio 2019 */

void * __thiscall FID_conflict__scalar_deleting_destructor_(void *this,uint param_1)

{
  FUN_00403280(this);
  if ((param_1 & 1) != 0) {
    FUN_00404600(this);
  }
  return this;
}

