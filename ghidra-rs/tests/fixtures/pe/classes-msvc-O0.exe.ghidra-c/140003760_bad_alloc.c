
/* Library Function - Single Match
    private: __cdecl std::bad_alloc::bad_alloc(char const * __ptr64 const) __ptr64
   
   Libraries: Visual Studio 2015 Debug, Visual Studio 2017 Debug, Visual Studio 2019 Debug, Visual
   Studio 2019 Release */

bad_alloc * __thiscall std::bad_alloc::bad_alloc(bad_alloc *this,char *param_1)

{
  exception::exception((exception *)this,param_1,1);
  *(undefined ***)this = vftable;
  return this;
}

