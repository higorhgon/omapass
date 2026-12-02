import QtQuick
import QtTest
import "qrc:/"

// An entry does not need a group: with the field empty the groups are only
// offered, and Enter keeps the entry at the root. Where a group is required
// (1Password's vaults) the first one is still picked up front.
TestCase {
    id: testCase
    name: "EntryFormModal"
    when: windowShown
    visible: true
    width: 700
    height: 700

    EntryFormModal {
        id: modal
        visible: false
    }

    SignalSpy {
        id: saved
        target: modal
        signalName: "submitted"
    }

    function init() {
        controller.groups = ["Pessoal", "Trabalho"];
        saved.clear();
    }

    function cleanup() {
        modal.visible = false;
        tryVerify(function() { return !modal.opened; }, 3000);
        modal.groupRequired = false;
        controller.groups = [];
    }

    function open() {
        modal.isEdit = false;
        modal.fields = {};
        modal.visible = true;
        tryVerify(function() { return modal.opened; }, 3000);
        keyClick(Qt.Key_Tab);
        tryVerify(function() { return modal.tabOrder[1].field.activeFocus; }, 3000,
                  "o teclado começa no grupo");
    }

    function test_enter_on_empty_group_keeps_the_root() {
        open();
        keyClick(Qt.Key_Return);
        compare(modal.tabOrder[1].text, "");
        tryVerify(function() { return modal.tabOrder[3].field.activeFocus; }, 3000,
                  "Enter segue para o título");

        keyClick(Qt.Key_G);
        keyClick(Qt.Key_Return);
        compare(saved.count, 1);
        compare(saved.signalArguments[0][0].group, "");
        compare(saved.signalArguments[0][0].title, "g");
    }

    function test_arrow_still_picks_a_group() {
        open();
        keyClick(Qt.Key_Down);
        keyClick(Qt.Key_Return);
        compare(modal.tabOrder[1].text, "Pessoal");
    }

    function test_typed_group_still_completes() {
        open();
        keyClick(Qt.Key_T);
        keyClick(Qt.Key_Return);
        compare(modal.tabOrder[1].text, "Trabalho");
    }

    function test_required_group_is_preselected() {
        modal.groupRequired = true;
        open();
        keyClick(Qt.Key_Return);
        compare(modal.tabOrder[1].text, "Pessoal");
    }

    // Bitwarden: who owns the item, then that owner's collections.
    function openBitwarden(fields) {
        controller.bitwardenOrganizations = [{ "id": "org-1", "name": "Equipe" }];
        controller.bitwardenCollections = [
            { "id": "col-1", "name": "Engenharia", "organizationId": "org-1" },
            { "id": "col-2", "name": "Outra", "organizationId": "org-2" }
        ];
        modal.noteSupported = true;
        modal.isEdit = !!fields.originalPath;
        modal.fields = fields;
        modal.visible = true;
        tryVerify(function() { return modal.opened; }, 3000);
    }

    function closeBitwarden() {
        modal.noteSupported = false;
        controller.bitwardenOrganizations = [];
        controller.bitwardenCollections = [];
    }

    function test_owner_defaults_to_me_without_collections() {
        openBitwarden({});
        const owner = findChild(modal, "ownerSelector");
        verify(owner.visible);
        compare(owner.options, ["Eu", "Equipe"]);
        compare(owner.currentIndex, 0);
        verify(!findChild(modal, "collectionsSection").visible);
        verify(modal.acceptEnabled);
        modal.submit();
        compare(saved.signalArguments[0][0].collectionIds, []);
        closeBitwarden();
    }

    function test_organization_owner_needs_a_collection() {
        openBitwarden({});
        const owner = findChild(modal, "ownerSelector");
        owner.currentIndex = 1;
        compare(modal.ownerOrgId, "org-1");
        verify(findChild(modal, "collectionsSection").visible);
        verify(!modal.acceptEnabled);
        verify(findChild(modal, "collectionRequired").visible);

        const section = findChild(modal, "collectionsSection");
        section.toggleCollection("col-2", "org-2");
        compare(modal.selectedCollections, [], "coleção de outro dono não entra");
        section.toggleCollection("col-1", "org-1");
        verify(modal.acceptEnabled);
        modal.submit();
        compare(saved.signalArguments[0][0].collectionIds, ["col-1"]);

        owner.currentIndex = 0;
        compare(modal.selectedCollections, [], "voltar para Eu solta as coleções");
        closeBitwarden();
    }

    function test_organization_item_keeps_its_owner() {
        openBitwarden({ "originalPath": "Login", "title": "Login",
                        "organizationId": "org-1", "collectionIds": ["col-1"] });
        verify(!findChild(modal, "ownerSelector").visible);
        const locked = findChild(modal, "ownerLocked");
        verify(locked.visible);
        compare(locked.text, "Equipe");
        compare(modal.ownerOrgId, "org-1");
        verify(modal.acceptEnabled);
        closeBitwarden();
    }

    // KeePassXC's tags: Enter adds what was typed, a separator closes a
    // tag, the arrows take an existing one, Backspace on an empty field
    // takes back the last, and the save carries the list.
    function openTags(tags) {
        controller.tagsSupported = true;
        controller.tags = ["Banco", "Trabalho"];
        modal.tagsSupported = true;
        modal.isEdit = true;
        modal.fields = { "group": "", "title": "Conta", "tags": tags };
        modal.visible = true;
        tryVerify(function() { return modal.opened; }, 3000);
        const field = findChild(modal, "tagField");
        verify(field);
        field.field.forceActiveFocus();
        tryVerify(function() { return field.field.activeFocus; }, 3000);
        return field;
    }

    function closeTags() {
        modal.tagsSupported = false;
        controller.tagsSupported = false;
        controller.tags = [];
    }

    function test_tags_are_added_removed_and_saved() {
        const field = openTags(["Pessoal"]);
        compare(modal.selectedTags, ["Pessoal"]);

        keyClick(Qt.Key_N);
        keyClick(Qt.Key_O);
        keyClick(Qt.Key_V);
        keyClick(Qt.Key_A);
        keyClick(Qt.Key_Return);
        compare(modal.selectedTags, ["Pessoal", "nova"], "Enter cria a tag digitada");
        compare(field.text, "");

        field.text = "banco;";
        compare(modal.selectedTags, ["Pessoal", "nova", "Banco"],
                "o separador fecha a tag, com a grafia da existente");
        compare(field.text, "");

        keyClick(Qt.Key_Backspace);
        compare(modal.selectedTags, ["Pessoal", "nova"], "Backspace no campo vazio tira a última");

        keyClick(Qt.Key_Down);
        keyClick(Qt.Key_Return);
        compare(modal.selectedTags, ["Pessoal", "nova", "Banco"], "a seta escolhe uma existente");

        field.text = "pendente";
        modal.submit();
        compare(saved.count, 1);
        compare(saved.signalArguments[0][0].tags, ["Pessoal", "nova", "Banco", "pendente"],
                "o que ficou digitado também vai");
        closeTags();
    }

    function test_enter_on_empty_tag_field_saves() {
        openTags([]);
        keyClick(Qt.Key_Return);
        compare(saved.count, 1);
        compare(saved.signalArguments[0][0].tags, []);
        closeTags();
    }

    function test_tags_stay_out_where_unsupported() {
        open();
        const section = findChild(modal, "tagsSection");
        verify(section);
        verify(!section.visible);
        modal.submit();
        compare(saved.count, 1);
        verify(saved.signalArguments[0][0].tags === undefined);
    }
}
