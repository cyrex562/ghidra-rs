
/* (anonymous namespace)::itanium_demangle::AbstractManglingParser<(anonymous
   namespace)::itanium_demangle::ManglingParser<(anonymous namespace)::DefaultAllocator>, (anonymous
   namespace)::DefaultAllocator>::SaveTemplateParams::SaveTemplateParams((anonymous
   namespace)::itanium_demangle::AbstractManglingParser<(anonymous
   namespace)::itanium_demangle::ManglingParser<(anonymous namespace)::DefaultAllocator>, (anonymous
   namespace)::DefaultAllocator>*) */

void __thiscall
(anonymous_namespace)::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
::SaveTemplateParams::SaveTemplateParams(SaveTemplateParams *this,AbstractManglingParser *param_1)

{
  SaveTemplateParams *pSVar1;
  undefined8 uVar2;
  long lVar3;
  AbstractManglingParser *pAVar4;
  AbstractManglingParser *pAVar5;
  AbstractManglingParser *pAVar6;
  SaveTemplateParams *pSVar7;
  
  *(AbstractManglingParser **)this = param_1;
  pSVar7 = this + 0x20;
  *(SaveTemplateParams **)(this + 8) = pSVar7;
  *(SaveTemplateParams **)(this + 0x10) = pSVar7;
  *(SaveTemplateParams **)(this + 0x18) = this + 0x40;
  *(undefined8 *)(this + 0x20) = 0;
  *(undefined8 *)(this + 0x28) = 0;
  *(undefined8 *)(this + 0x30) = 0;
  *(undefined8 *)(this + 0x38) = 0;
  pSVar1 = this + 0x58;
  *(SaveTemplateParams **)(this + 0x40) = pSVar1;
  *(SaveTemplateParams **)(this + 0x48) = pSVar1;
  *(SaveTemplateParams **)(this + 0x50) = this + 0x98;
  *(undefined8 *)(this + 0x58) = 0;
  *(undefined8 *)(this + 0x60) = 0;
  *(undefined8 *)(this + 0x68) = 0;
  *(undefined8 *)(this + 0x70) = 0;
  *(undefined8 *)(this + 0x78) = 0;
  *(undefined8 *)(this + 0x80) = 0;
  *(undefined8 *)(this + 0x88) = 0;
  *(undefined8 *)(this + 0x90) = 0;
  pAVar5 = *(AbstractManglingParser **)(param_1 + 0x298);
  pAVar4 = param_1 + 0x2b0;
  if (pAVar5 == pAVar4) {
    _memmove(pSVar7,pAVar5,*(long *)(param_1 + 0x2a0) - (long)pAVar5);
    pAVar4 = *(AbstractManglingParser **)(param_1 + 0x298);
    *(SaveTemplateParams **)(this + 0x10) = pSVar7 + (*(long *)(param_1 + 0x2a0) - (long)pAVar4);
    *(AbstractManglingParser **)(param_1 + 0x2a0) = pAVar4;
    pSVar7 = *(SaveTemplateParams **)(this + 0x40);
  }
  else {
    *(AbstractManglingParser **)(this + 8) = pAVar5;
    uVar2 = *(undefined8 *)(param_1 + 0x2a8);
    *(undefined8 *)(this + 0x10) = *(undefined8 *)(param_1 + 0x2a0);
    *(undefined8 *)(this + 0x18) = uVar2;
    *(AbstractManglingParser **)(param_1 + 0x298) = pAVar4;
    *(AbstractManglingParser **)(param_1 + 0x2a0) = pAVar4;
    *(AbstractManglingParser **)(param_1 + 0x2a8) = param_1 + 0x2d0;
    pSVar7 = pSVar1;
  }
  pAVar6 = *(AbstractManglingParser **)(param_1 + 0x240);
  pAVar5 = param_1 + 600;
  if (pAVar6 == pAVar5) {
    if (pSVar7 != pSVar1) {
      _free(pSVar7);
      *(SaveTemplateParams **)(this + 0x40) = pSVar1;
      *(SaveTemplateParams **)(this + 0x48) = pSVar1;
      *(SaveTemplateParams **)(this + 0x50) = this + 0x98;
      pAVar6 = *(AbstractManglingParser **)(param_1 + 0x240);
      pSVar7 = pSVar1;
    }
    _memmove(pSVar7,pAVar6,*(long *)(param_1 + 0x248) - (long)pAVar6);
    lVar3 = *(long *)(param_1 + 0x240);
    *(long *)(this + 0x48) = (*(long *)(param_1 + 0x248) - lVar3) + *(long *)(this + 0x40);
    *(long *)(param_1 + 0x248) = lVar3;
    param_1 = *(AbstractManglingParser **)this;
    pAVar5 = *(AbstractManglingParser **)(param_1 + 0x240);
    pAVar4 = *(AbstractManglingParser **)(param_1 + 0x298);
  }
  else {
    *(AbstractManglingParser **)(this + 0x40) = pAVar6;
    if (pSVar7 == pSVar1) {
      uVar2 = *(undefined8 *)(param_1 + 0x250);
      *(undefined8 *)(this + 0x48) = *(undefined8 *)(param_1 + 0x248);
      *(undefined8 *)(this + 0x50) = uVar2;
      *(AbstractManglingParser **)(param_1 + 0x240) = pAVar5;
      *(AbstractManglingParser **)(param_1 + 0x248) = pAVar5;
      *(AbstractManglingParser **)(param_1 + 0x250) = param_1 + 0x298;
    }
    else {
      *(SaveTemplateParams **)(param_1 + 0x240) = pSVar7;
      uVar2 = *(undefined8 *)(this + 0x48);
      *(undefined8 *)(this + 0x48) = *(undefined8 *)(param_1 + 0x248);
      *(undefined8 *)(param_1 + 0x248) = uVar2;
      uVar2 = *(undefined8 *)(this + 0x50);
      *(undefined8 *)(this + 0x50) = *(undefined8 *)(param_1 + 0x250);
      *(undefined8 *)(param_1 + 0x250) = uVar2;
      pAVar5 = *(AbstractManglingParser **)(param_1 + 0x240);
      *(AbstractManglingParser **)(param_1 + 0x248) = pAVar5;
    }
  }
  *(AbstractManglingParser **)(param_1 + 0x2a0) = pAVar4;
  *(AbstractManglingParser **)(param_1 + 0x248) = pAVar5;
  return;
}

