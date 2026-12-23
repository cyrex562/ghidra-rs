
string * describe(string *__return_storage_ptr__,int argc)

{
  long in_FS_OFFSET;
  int argc_local;
  string *s;
  allocator<char> local_51;
  allocator<char> *local_50;
  string local_48;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  local_50 = &local_51;
                    /* try { // try from 00402e2a to 00402e2e has its CatchHandler @ 00402e7d */
  std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::basic_string<>
            (__return_storage_ptr__,"n=",&local_51);
  std::__new_allocator<char>::~__new_allocator(&local_51.super___new_allocator<char>);
  std::__cxx11::to_string(&local_48,argc);
                    /* try { // try from 00402e5b to 00402e5f has its CatchHandler @ 00402eb0 */
  std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::operator+=
            (__return_storage_ptr__,&local_48);
  std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::~basic_string
            (&local_48);
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return __return_storage_ptr__;
}

