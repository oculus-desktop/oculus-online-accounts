/* The enums of goabackendenums.h, which stays in C */
namespace Goa {
    [CCode (cheader_filename = "goabackend/goabackendenums.h", cname = "GoaProviderGroup", cprefix = "GOA_PROVIDER_GROUP_", has_type_id = false)]
    public enum ProviderGroup {
        BRANDED,
        CONTACTS,
        MAIL,
        TICKETING,
        CHAT,
        INVALID
    }

    [Flags]
    [CCode (cheader_filename = "goabackend/goabackendenums.h", cname = "GoaProviderFeatures", cprefix = "GOA_PROVIDER_FEATURE_", has_type_id = false)]
    public enum ProviderFeatures {
        BRANDED,
        MAIL,
        CALENDAR,
        CONTACTS,
        CHAT,
        DOCUMENTS,
        PHOTOS,
        FILES,
        TICKETING,
        READ_LATER,
        PRINTERS,
        MAPS,
        MUSIC,
        TODO,
        INVALID
    }
}
