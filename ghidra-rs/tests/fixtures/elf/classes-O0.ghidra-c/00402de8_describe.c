
/* describe(int) */

string * describe(int param_1)

{
  int in_ESI;
  undefined4 in_register_0000003c;
  string *this;
  long in_FS_OFFSET;
  allocator local_51;
  allocator *local_50;
  __cxx11 local_48 [40];
  long local_20;
  
  this = (string *)CONCAT44(in_register_0000003c,param_1);
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  local_50 = &local_51;
                    /* try { // try from 00402e2a to 00402e2e has its CatchHandler @ 00402e7d */
  std::__cxx11::string::string<std::allocator<char>>(this,"n=",&local_51);
  std::__new_allocator<char>::~__new_allocator((__new_allocator<char> *)&local_51);
  std::__cxx11::to_string(local_48,in_ESI);
                    /* try { // try from 00402e5b to 00402e5f has its CatchHandler @ 00402eb0 */
  std::__cxx11::string::operator+=(this,(string *)local_48);
  std::__cxx11::string::~string((string *)local_48);
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return this;
}

