
/* (anonymous namespace)::itanium_demangle::Node* (anonymous
   namespace)::itanium_demangle::AbstractManglingParser<(anonymous
   namespace)::itanium_demangle::ManglingParser<(anonymous namespace)::DefaultAllocator>, (anonymous
   namespace)::DefaultAllocator>::make<(anonymous namespace)::itanium_demangle::EnableIfAttr,
   (anonymous namespace)::itanium_demangle::NodeArray>((anonymous
   namespace)::itanium_demangle::NodeArray&&) */

Node * __thiscall
(anonymous_namespace)::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
::
make<(anonymous_namespace)::itanium_demangle::EnableIfAttr,(anonymous_namespace)::itanium_demangle::NodeArray>
          (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
           *this,NodeArray *param_1)

{
  long *plVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  long *plVar4;
  long lVar5;
  
  plVar1 = *(long **)(this + 0x1330);
  lVar5 = plVar1[1];
  plVar4 = plVar1;
  if (lVar5 - 0xfd0U < 0xfffffffffffff010) {
    plVar4 = _malloc(0x1000);
    if (plVar4 == (long *)0x0) {
                    /* WARNING: Subroutine does not return */
      std::terminate();
    }
    *plVar4 = (long)plVar1;
    plVar4[1] = 0;
    *(long **)(this + 0x1330) = plVar4;
    lVar5 = 0;
  }
  plVar4[1] = lVar5 + 0x20;
  uVar2 = *(undefined8 *)param_1;
  uVar3 = *(undefined8 *)(param_1 + 8);
  *(undefined1 *)((long)plVar4 + lVar5 + 0x18) = 10;
  *(ushort *)((long)plVar4 + lVar5 + 0x19) =
       *(ushort *)((long)plVar4 + lVar5 + 0x19) & 0xf000 | 0x540;
  *(undefined ***)((long)plVar4 + lVar5 + 0x10) = &PTR_hasRHSComponentSlow_100025650;
  *(undefined8 *)((long)plVar4 + lVar5 + 0x20) = uVar2;
  *(undefined8 *)((long)plVar4 + lVar5 + 0x28) = uVar3;
  return (Node *)((long)plVar4 + lVar5 + 0x10);
}

