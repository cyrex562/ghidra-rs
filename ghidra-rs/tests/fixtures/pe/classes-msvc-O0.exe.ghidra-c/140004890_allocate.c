
/* Library Function - Single Match
    public: char * __ptr64 __cdecl std::allocator<char>::allocate(unsigned __int64) __ptr64
   
   Libraries: Visual Studio 2019 Debug, Visual Studio 2019 Release */

char * __thiscall std::allocator<char>::allocate(allocator<char> *this,__uint64 param_1)

{
  __uint64 _Var1;
  char *pcVar2;
  
  _Var1 = _Get_size_of_n<1>(param_1);
  pcVar2 = (char *)FUN_140002010(_Var1);
  return pcVar2;
}

