
int __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
compare(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
       ulong64 param_1,ulong64 param_2,
       basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *param_3,
       ulong64 param_4,ulong64 param_5)

{
  byte bVar1;
  ushort uVar2;
  ushort uVar3;
  int iVar4;
  longlong lVar5;
  longlong lVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  bool bVar9;
  
  bVar9 = ((byte)(param_3->field0_0x0).__padding1_917_ & 1) != 0;
  lVar5 = (longlong)&(param_3->field0_0x0).__rep_ + 2;
  if (bVar9) {
    lVar5 = *(longlong *)((longlong)&(param_3->field0_0x0).__rep_ + 0x10);
  }
  uVar8 = (ulonglong)((byte)(param_3->field0_0x0).__padding1_917_ >> 1);
  if (bVar9) {
    uVar8 = *(ulonglong *)((longlong)&(param_3->field0_0x0).__rep_ + 8);
  }
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    uVar7 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar7 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if (param_1 <= uVar7) {
    if (uVar7 - param_1 < param_2) {
      param_2 = uVar7 - param_1;
    }
    if (param_4 <= uVar8) {
      if (uVar8 - param_4 < param_5) {
        param_5 = uVar8 - param_4;
      }
      uVar8 = param_2;
      if (param_5 < param_2) {
        uVar8 = param_5;
      }
      if (uVar8 != 0) {
        if ((bVar1 & 1) == 0) {
          lVar6 = (longlong)&(this->field0_0x0).__rep_ + 2;
        }
        else {
          lVar6 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
        }
        uVar7 = 0;
        do {
          uVar2 = *(ushort *)(lVar5 + uVar7 * 2 + param_4 * 2);
          uVar3 = *(ushort *)(lVar6 + uVar7 * 2 + param_1 * 2);
          if (uVar2 < uVar3) {
            return 1;
          }
          if (uVar3 < uVar2) {
            return -1;
          }
          uVar7 = uVar7 + 1;
        } while (uVar8 != uVar7);
      }
      iVar4 = 0;
      if (param_2 != param_5) {
        iVar4 = (uint)(param_5 <= param_2) * 2 + -1;
      }
      return iVar4;
    }
  }
                    /* WARNING: Subroutine does not return */
  __1::__throw_out_of_range("string_view::substr");
}

