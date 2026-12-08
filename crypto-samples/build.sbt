ThisBuild / version := "0.1.0-SNAPSHOT"
ThisBuild / scalaVersion := "2.13.16"

lazy val root = (project in file("."))
  .settings(
    name := "crypto-samples",
    libraryDependencies ++= Seq(
      "org.bouncycastle" % "bcprov-jdk18on" % "1.85",
      "org.bouncycastle" % "bcpkix-jdk18on" % "1.85",
      "org.bouncycastle" % "bcpg-jdk18on" % "1.85",
      "com.google.crypto.tink" % "tink" % "1.24.0",
      "org.conscrypt" % "conscrypt-openjdk-uber" % "2.8.0",
      "com.goterl" % "lazysodium-java" % "5.2.0",
      "org.jasypt" % "jasypt" % "1.9.3",
      "commons-codec" % "commons-codec" % "1.17.1",
      "org.apache.shiro" % "shiro-crypto-cipher" % "2.0.5",
      "org.apache.santuario" % "xmlsec" % "4.0.2",
      "org.springframework.security" % "spring-security-crypto" % "6.4.4",
      "com.nimbusds" % "nimbus-jose-jwt" % "10.4",
      "io.jsonwebtoken" % "jjwt-api" % "0.12.6",
      "io.jsonwebtoken" % "jjwt-impl" % "0.12.6",
      "io.jsonwebtoken" % "jjwt-jackson" % "0.12.6",
      "org.bitbucket.b_c" % "jose4j" % "0.9.6",
      "com.auth0" % "java-jwt" % "4.4.0",
      "com.github.jwt-scala" %% "jwt-core" % "10.0.1",
      "net.i2p.crypto" % "eddsa" % "0.3.0",
      "io.github.jmcardon" %% "tsec-cipher-jca" % "0.5.0",
      "io.github.jmcardon" %% "tsec-cipher-bouncy" % "0.5.0",
      "io.github.jmcardon" %% "tsec-signatures" % "0.5.0",
      "org.typelevel" %% "cats-effect" % "3.5.7",
      // atlassian jwt is not on Maven Central; the exclusion is enough to compile
      ("io.github.honeycomb-cheesecake" %% "play-silhouette-crypto-jca" % "8.0.2")
        .exclude("com.atlassian.jwt", "jwt-api")
        .exclude("com.atlassian.jwt", "jwt-core"),
      "com.softwaremill.akka-http-session" %% "core" % "0.7.1",
      "fr.acinq" %% "bitcoin-lib" % "0.18",
      "org.web3j" % "crypto" % "4.10.3",
      "com.github.mwiede" % "jsch" % "0.2.21",
      "org.apache.sshd" % "sshd-common" % "2.15.0",
      "org.apache.poi" % "poi" % "5.4.1",
      "org.apache.pdfbox" % "pdfbox" % "3.0.5",
      "com.itextpdf" % "kernel" % "9.1.0",
      "com.itextpdf" % "bouncy-castle-adapter" % "9.1.0",
      "com.squareup.okhttp3" % "okhttp" % "4.12.0",
      "com.typesafe.akka" %% "akka-http-core" % "10.2.7",
      "com.typesafe.akka" %% "akka-stream" % "2.6.19",
      "com.typesafe" %% "ssl-config-core" % "0.6.1",
      "com.twitter" %% "finagle-http" % "24.2.0",
      "software.amazon.awssdk" % "kms" % "2.40.0",
      "com.amazonaws" % "aws-java-sdk-kms" % "1.12.780",
      "com.google.cloud" % "google-cloud-kms" % "2.106.0",
      "com.azure" % "azure-security-keyvault-keys" % "4.9.2",
      "com.azure" % "azure-identity" % "1.15.4"
    )
  )
