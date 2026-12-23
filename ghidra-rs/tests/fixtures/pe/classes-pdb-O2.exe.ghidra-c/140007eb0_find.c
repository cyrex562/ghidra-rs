
ulong64 __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::find
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          char *param_1,ulong64 param_2,ulong64 param_3)

{
  char cVar1;
  int iVar2;
  ulong64 uVar3;
  longlong lVar4;
  uchar *puVar5;
  longlong lVar6;
  ulonglong uVar7;
  uchar *puVar8;
  bool bVar9;
  
  bVar9 = ((byte)(this->field0_0x0).__padding1_917_ & 1) != 0;
  lVar6 = (longlong)&(this->field0_0x0).__rep_ + 1;
  if (bVar9) {
    lVar6 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  uVar7 = (ulonglong)((byte)(this->field0_0x0).__padding1_917_ >> 1);
  if (bVar9) {
    uVar7 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  lVar4 = uVar7 - param_2;
  uVar3 = 0xffffffffffffffff;
  if (param_2 <= uVar7) {
    if (param_3 == 0) {
      uVar3 = param_2;
    }
    else {
      puVar8 = (uchar *)(lVar6 + uVar7);
      puVar5 = puVar8;
      if ((longlong)param_3 <= lVar4) {
        puVar5 = (uchar *)(lVar6 + param_2);
        cVar1 = *param_1;
        do {
          puVar5 = memchr(puVar5,(int)cVar1,(lVar4 - param_3) + 1);
          if (puVar5 == (uchar *)0x0) break;
          iVar2 = memcmp(puVar5,(uchar *)param_1,param_3);
          if (iVar2 == 0) goto LAB_140007f4e;
          puVar5 = puVar5 + 1;
          lVar4 = (longlong)puVar8 - (longlong)puVar5;
        } while ((longlong)param_3 <= lVar4);
        puVar5 = puVar8;
      }
LAB_140007f4e:
      uVar3 = 0xffffffffffffffff;
      if (puVar5 != puVar8) {
        uVar3 = (longlong)puVar5 - lVar6;
      }
    }
  }
  return uVar3;
}

