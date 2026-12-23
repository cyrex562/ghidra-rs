
long __cdecl
std::__1::stol(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>
               *param_1,ulong64 *param_2,int param_3)

{
  long lVar1;
  _func___cdecl_long_wchar_t_ptr_wchar_t_ptr_ptr_int *in_stack_ffffffffffffffd8;
  basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>_u_0 local_20;
  
  local_20.__padding1_917_ =
       (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
        )0x8;
  local_20._1_4_ = 0x6c6f7473;
  local_20._5_1_ = 0;
  lVar1 = `anonymous_namespace'::
          as_integer_helper<long,std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>,long_(*)(const_wchar_t_*,_wchar_t_**,_int)>
                    ((basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *)
                     &local_20.__padding1_917_,param_1,param_2,param_3,in_stack_ffffffffffffffd8);
  return lVar1;
}

