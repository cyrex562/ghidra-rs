
/* Library Function - Multiple Matches With Same Base Name
    public: __thiscall
   CancellationTokenRegistration_TaskProc::CancellationTokenRegistration_TaskProc(void
   (__cdecl*)(void *),void *,int)
    public: __thiscall
   Concurrency::details::CancellationTokenRegistration_TaskProc::CancellationTokenRegistration_TaskProc(void
   (__cdecl*)(void *),void *,int)
   
   Libraries: Visual Studio 2012, Visual Studio 2015, Visual Studio 2017, Visual Studio 2019 */

undefined4 * __thiscall
CancellationTokenRegistration_TaskProc
          (void *this,undefined4 param_1,undefined4 param_2,undefined4 param_3)

{
  FUN_00402f40(this,param_1);
  *(undefined ***)this = geo::Rect::vftable;
  *(undefined4 *)((int)this + 8) = param_2;
  *(undefined4 *)((int)this + 0xc) = param_3;
  return this;
}

