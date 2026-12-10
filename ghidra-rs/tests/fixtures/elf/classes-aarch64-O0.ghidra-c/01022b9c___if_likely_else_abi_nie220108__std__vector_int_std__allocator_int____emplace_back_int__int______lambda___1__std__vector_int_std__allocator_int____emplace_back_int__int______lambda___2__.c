
/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* void std::__if_likely_else[abi:nie220108]<std::vector<int, std::allocator<int>
   >::emplace_back<int>(int&&)::{lambda()#1}, std::vector<int, std::allocator<int>
   >::emplace_back<int>(int&&)::{lambda()#2}>(bool, std::vector<int, std::allocator<int>
   >::emplace_back<int>(int&&)::{lambda()#1}, std::vector<int, std::allocator<int>
   >::emplace_back<int>(int&&)::{lambda()#2}) */

void std::
     __if_likely_else_abi_nie220108_<std::vector<int,std::allocator<int>>::emplace_back<int>(int&&)::_lambda()_1_,std::vector<int,std::allocator<int>>::emplace_back<int>(int&&)::_lambda()_2_>
               (byte param_1,_lambda___1_ *param_2,_lambda___2_ *param_3)

{
  if ((param_1 & 1) == 0) {
    vector<int,std::allocator<int>>::emplace_back<int>(int&&)::{lambda()#2}::operator()(param_3);
  }
  else {
    vector<int,std::allocator<int>>::emplace_back<int>(int&&)::{lambda()#1}::operator()(param_2);
  }
  return;
}

