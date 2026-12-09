
/* Library Function - Single Match
    unsigned int __cdecl std::_Get_size_of_n<8>(unsigned int)
   
   Libraries: Visual Studio 2019 Debug, Visual Studio 2019 Release */

uint __cdecl std::_Get_size_of_n<8>(uint param_1)

{
  if (0x3fffffff < param_1) {
    FUN_00403c90();
  }
  return param_1 << 2;
}

